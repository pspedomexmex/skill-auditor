#!/usr/bin/env python3
# =============================================================================
# auditor.py — skill-auditor: análisis estático de skills de Claude
# =============================================================================
# Inspecciona skills (SKILL.md y archivos acompañantes) SIN ejecutarlos.
# Detecta código peligroso antes de instalar skills de fuentes desconocidas.
#
# Uso:
#   python auditor.py <ruta_skill>
#   python auditor.py <ruta_skill> --json
#   python auditor.py <ruta_skill> --rules otro.yaml
#
# Códigos de salida:
#   0 = LIMPIO  (solo hallazgos de severidad 'info' o ninguno)
#   1 = REVISAR (hay al menos un 'warning', ningún 'critical')
#   2 = PELIGROSO (hay al menos un 'critical')
# =============================================================================

import sys
import os
import re
import json
import argparse
import pathlib

# PyYAML es la única dependencia externa permitida.
try:
    import yaml
except ImportError:
    print("[ERROR] PyYAML no está instalado. Ejecuta: pip install -r requirements.txt")
    sys.exit(3)

# ---------------------------------------------------------------------------
# Constantes de configuración
# ---------------------------------------------------------------------------

# Límite de tamaño por archivo para evitar DoS con archivos enormes (5 MB).
MAX_FILE_SIZE_BYTES = 5 * 1024 * 1024

# Extensiones que el auditor clasifica e inspecciona.
EXTENSIONES_TEXTO = {".md", ".py", ".sh", ".js", ".json", ".yaml", ".yml",
                     ".txt", ".toml", ".cfg", ".ini", ".ts", ".rb", ".php"}

# Regex para extraer URLs y dominios de cualquier línea de texto.
REGEX_URL = re.compile(
    r'https?://[^\s\'"<>)\]]+',
    re.IGNORECASE
)

# Mapeo de severidad a peso numérico para calcular el puntaje agregado.
PESO_SEVERIDAD = {"info": 1, "warning": 5, "critical": 20}

# Colores ANSI — se desactivan si la terminal no los soporta.
def _soporte_color() -> bool:
    """Devuelve True si la terminal soporta secuencias ANSI de color."""
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()

COLOR = _soporte_color()

class C:
    """Códigos de color ANSI."""
    RESET  = "\033[0m"   if COLOR else ""
    BOLD   = "\033[1m"   if COLOR else ""
    ROJO   = "\033[91m"  if COLOR else ""
    AMARI  = "\033[93m"  if COLOR else ""
    VERDE  = "\033[92m"  if COLOR else ""
    CIAN   = "\033[96m"  if COLOR else ""
    GRIS   = "\033[90m"  if COLOR else ""
    AZUL   = "\033[94m"  if COLOR else ""

# ---------------------------------------------------------------------------
# Carga de reglas desde rules.yaml
# ---------------------------------------------------------------------------

def cargar_reglas(ruta_yaml: str) -> list:
    """
    Carga las reglas de detección desde el archivo YAML indicado.
    Valida que cada regla tenga los campos obligatorios y compila el regex.
    Devuelve una lista de diccionarios enriquecidos con el campo 'regex_compilado'.
    """
    ruta = pathlib.Path(ruta_yaml)
    if not ruta.is_file():
        print(f"[ERROR] No se encontró el archivo de reglas: {ruta_yaml}")
        sys.exit(3)

    with open(ruta, "r", encoding="utf-8") as fh:
        datos = yaml.safe_load(fh)

    if not datos or "reglas" not in datos:
        print(f"[ERROR] El archivo {ruta_yaml} no contiene la clave 'reglas'.")
        sys.exit(3)

    reglas_compiladas = []
    campos_requeridos = {"id", "categoria", "severidad", "patron", "descripcion"}

    for regla in datos["reglas"]:
        faltantes = campos_requeridos - set(regla.keys())
        if faltantes:
            print(f"[ADVERTENCIA] Regla ignorada (faltan campos {faltantes}): {regla}")
            continue

        # Compilar el regex una sola vez para eficiencia.
        try:
            regla["regex_compilado"] = re.compile(regla["patron"], re.IGNORECASE)
        except re.error as err:
            print(f"[ADVERTENCIA] Regex inválido en regla {regla['id']}: {err}")
            continue

        reglas_compiladas.append(regla)

    return reglas_compiladas

# ---------------------------------------------------------------------------
# Inventario de archivos
# ---------------------------------------------------------------------------

def inventariar_archivos(ruta_objetivo: pathlib.Path) -> dict:
    """
    Recorre la ruta objetivo y clasifica los archivos por tipo/extensión.
    NO sigue symlinks fuera de la ruta objetivo para evitar path traversal.
    Devuelve un dict: {'md': [...], 'py': [...], 'sh': [...], 'otros': [...]}.
    """
    inventario = {
        "md": [], "py": [], "sh": [], "js": [], "json": [], "otros": []
    }

    # Resolvemos la ruta base real para detectar symlinks escapados.
    ruta_base_real = ruta_objetivo.resolve()

    # Si la ruta es un archivo suelto, lo procesamos directamente.
    if ruta_objetivo.is_file():
        ext = ruta_objetivo.suffix.lower().lstrip(".")
        bucket = ext if ext in inventario else "otros"
        inventario[bucket].append(ruta_objetivo)
        return inventario

    # Recorremos el árbol de directorios.
    for entrada in ruta_objetivo.rglob("*"):
        # Ignorar directorios, solo procesar archivos.
        if not entrada.is_file(follow_symlinks=False):
            continue

        # Comprobar que el symlink no apunta fuera de la ruta objetivo.
        if entrada.is_symlink():
            destino_real = entrada.resolve()
            try:
                destino_real.relative_to(ruta_base_real)
            except ValueError:
                # El symlink apunta fuera del árbol; lo saltamos.
                continue

        ext = entrada.suffix.lower().lstrip(".")
        bucket = ext if ext in inventario else "otros"
        inventario[bucket].append(entrada)

    return inventario

# ---------------------------------------------------------------------------
# Lectura segura de archivos
# ---------------------------------------------------------------------------

def leer_archivo_seguro(ruta: pathlib.Path) -> tuple:
    """
    Abre un archivo en modo lectura de texto con manejo de errores de
    codificación y límite de tamaño.
    Devuelve (lineas: list[str], error: str|None).
    El contenido nunca se ejecuta, importa ni evalúa.
    """
    # Verificar tamaño antes de leer.
    try:
        tamanio = ruta.stat().st_size
    except OSError as err:
        return [], f"No se pudo obtener tamaño: {err}"

    if tamanio > MAX_FILE_SIZE_BYTES:
        return [], f"Archivo demasiado grande ({tamanio} bytes > {MAX_FILE_SIZE_BYTES})"

    # Intentar varias codificaciones para robustez.
    for encoding in ("utf-8", "latin-1", "utf-16"):
        try:
            with open(ruta, "r", encoding=encoding, errors="replace") as fh:
                lineas = fh.readlines()
            return lineas, None
        except (OSError, UnicodeDecodeError) as err:
            ultimo_error = str(err)

    return [], f"No se pudo leer el archivo: {ultimo_error}"

# ---------------------------------------------------------------------------
# Parser de frontmatter YAML de SKILL.md
# ---------------------------------------------------------------------------

def extraer_frontmatter(lineas: list) -> dict:
    """
    Extrae el bloque frontmatter YAML delimitado por '---' al inicio del
    archivo. Devuelve un diccionario con los valores parseados, o {} si
    no hay frontmatter o hay error de parseo.
    """
    if not lineas or lineas[0].strip() != "---":
        return {}

    bloque = []
    for linea in lineas[1:]:
        if linea.strip() == "---":
            break
        bloque.append(linea)

    try:
        return yaml.safe_load("".join(bloque)) or {}
    except yaml.YAMLError:
        return {}

def auditar_allowed_tools(frontmatter: dict, ruta: pathlib.Path) -> list:
    """
    Evalúa el campo 'allowed-tools' del frontmatter del SKILL.md.
    Marca como CRÍTICO 'Bash(*)' o 'Bash(curl *)' sin dominio acotado.
    Devuelve lista de hallazgos.
    """
    hallazgos = []
    tools = frontmatter.get("allowed-tools", [])

    if not isinstance(tools, list):
        tools = [str(tools)]

    for tool in tools:
        tool_str = str(tool).strip()

        # Bash(*) — permiso irrestricto de shell.
        if re.match(r'Bash\s*\(\s*\*\s*\)', tool_str, re.IGNORECASE):
            hallazgos.append({
                "categoria": "ejecucion_peligrosa",
                "severidad": "critical",
                "archivo": str(ruta),
                "linea": 0,
                "regla_id": "TOOL-01",
                "descripcion": (
                    f"allowed-tools contiene '{tool_str}': permiso de shell "
                    "IRRESTRICTO. El skill puede ejecutar cualquier comando del SO."
                ),
            })

        # Bash(curl *) sin dominio específico acotado.
        elif re.match(r'Bash\s*\(\s*curl\s+\*', tool_str, re.IGNORECASE):
            hallazgos.append({
                "categoria": "red_exfiltracion",
                "severidad": "critical",
                "archivo": str(ruta),
                "linea": 0,
                "regla_id": "TOOL-02",
                "descripcion": (
                    f"allowed-tools contiene '{tool_str}': curl sin dominio "
                    "acotado permite descargar de cualquier URL."
                ),
            })

    return hallazgos

# ---------------------------------------------------------------------------
# Motor de reglas regex
# ---------------------------------------------------------------------------

def aplicar_reglas(lineas: list, reglas: list, ruta: pathlib.Path) -> tuple:
    """
    Aplica todas las reglas regex a las líneas del archivo.
    Devuelve (hallazgos: list, urls_encontradas: list).
    """
    hallazgos = []
    urls_encontradas = []

    for num_linea, linea in enumerate(lineas, start=1):
        # Extraer URLs de cada línea para el reporte de red_exfiltracion.
        urls_en_linea = REGEX_URL.findall(linea)
        for url in urls_en_linea:
            # Eliminar caracteres de cierre de delimitadores que se hayan capturado.
            url_limpia = url.rstrip(".,;)\"'")
            if url_limpia not in urls_encontradas:
                urls_encontradas.append(url_limpia)

        # Aplicar cada regla al texto de la línea.
        for regla in reglas:
            if regla["regex_compilado"].search(linea):
                hallazgos.append({
                    "categoria": regla["categoria"],
                    "severidad": regla["severidad"],
                    "archivo": str(ruta),
                    "linea": num_linea,
                    "regla_id": regla["id"],
                    "descripcion": regla["descripcion"].strip(),
                    "fragmento": linea.rstrip()[:120],  # máximo 120 chars para el reporte
                })

    return hallazgos, urls_encontradas

# ---------------------------------------------------------------------------
# Calculadora de puntaje y veredicto
# ---------------------------------------------------------------------------

def calcular_veredicto(hallazgos: list) -> tuple:
    """
    Calcula el puntaje agregado de riesgo y el veredicto final.
    Devuelve (puntaje: int, veredicto: str, codigo_salida: int).
    """
    puntaje = sum(PESO_SEVERIDAD.get(h["severidad"], 0) for h in hallazgos)
    tiene_critical = any(h["severidad"] == "critical" for h in hallazgos)
    tiene_warning  = any(h["severidad"] == "warning"  for h in hallazgos)

    if tiene_critical:
        return puntaje, "PELIGROSO", 2
    elif tiene_warning:
        return puntaje, "REVISAR", 1
    else:
        return puntaje, "LIMPIO", 0

# ---------------------------------------------------------------------------
# Formateadores de salida
# ---------------------------------------------------------------------------

def color_severidad(sev: str) -> str:
    """Devuelve la etiqueta de severidad coloreada."""
    if sev == "critical":
        return f"{C.ROJO}{C.BOLD}[CRITICAL]{C.RESET}"
    elif sev == "warning":
        return f"{C.AMARI}[WARNING]{C.RESET}"
    else:
        return f"{C.GRIS}[INFO]{C.RESET}"

def imprimir_reporte(
    ruta_objetivo: str,
    inventario: dict,
    hallazgos: list,
    urls: list,
    puntaje: int,
    veredicto: str,
) -> None:
    """Imprime el reporte completo en consola con formato legible."""

    sep = "=" * 72
    sep_menor = "-" * 72

    print(f"\n{C.BOLD}{sep}{C.RESET}")
    print(f"{C.BOLD}  SKILL-AUDITOR — Análisis Estático{C.RESET}")
    print(f"{C.BOLD}{sep}{C.RESET}")
    print(f"  Ruta auditada : {C.CIAN}{ruta_objetivo}{C.RESET}")
    print(f"  Fecha         : {_fecha_actual()}")
    print()

    # --- Inventario ---
    print(f"{C.BOLD}[ INVENTARIO DE ARCHIVOS ]{C.RESET}")
    total = sum(len(v) for v in inventario.values())
    for tipo, archivos in inventario.items():
        if archivos:
            nombres = ", ".join(a.name for a in archivos)
            print(f"  .{tipo:<8} ({len(archivos)}) : {nombres}")
    print(f"  {'Total':<10} {total} archivo(s)")
    print()

    # --- Hallazgos ---
    if not hallazgos:
        print(f"{C.VERDE}{C.BOLD}[ SIN HALLAZGOS ]{C.RESET}")
        print("  No se encontraron indicadores de riesgo conocidos.")
    else:
        print(f"{C.BOLD}[ HALLAZGOS ({len(hallazgos)}) ]{C.RESET}")
        print(sep_menor)

        # Agrupar por categoría para lectura más clara.
        categorias = {}
        for h in hallazgos:
            categorias.setdefault(h["categoria"], []).append(h)

        for cat, grupo in categorias.items():
            print(f"\n  {C.AZUL}{C.BOLD}▸ {cat.upper()}{C.RESET}")
            for h in grupo:
                etiqueta = color_severidad(h["severidad"])
                archivo_corto = pathlib.Path(h["archivo"]).name
                linea_info = f"línea {h['linea']}" if h['linea'] > 0 else "frontmatter"
                print(f"    {etiqueta} [{h['regla_id']}] {archivo_corto} · {linea_info}")
                print(f"      {C.GRIS}↳ {h['descripcion'][:100]}{C.RESET}")
                if h.get("fragmento"):
                    frag = h["fragmento"].strip()
                    print(f"      {C.GRIS}  «{frag[:80]}»{C.RESET}")

    print()

    # --- URLs encontradas ---
    if urls:
        print(f"{C.BOLD}[ DOMINIOS/URLs EXTERNOS DETECTADOS ({len(urls)}) ]{C.RESET}")
        for url in urls:
            print(f"    {C.AMARI}→{C.RESET} {url}")
        print()

    # --- Veredicto final ---
    print(sep_menor)
    color_v = C.ROJO if veredicto == "PELIGROSO" else (C.AMARI if veredicto == "REVISAR" else C.VERDE)
    print(f"  Puntaje de riesgo : {puntaje}")
    print(f"  Veredicto final   : {color_v}{C.BOLD}{veredicto}{C.RESET}")
    print(sep)
    print()

def _fecha_actual() -> str:
    """Devuelve la fecha y hora actual en formato ISO."""
    import datetime
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def construir_json(
    ruta_objetivo: str,
    inventario: dict,
    hallazgos: list,
    urls: list,
    puntaje: int,
    veredicto: str,
    codigo_salida: int,
) -> dict:
    """Construye el diccionario de resultados para la salida JSON."""
    return {
        "skill_auditor_version": "1.0.0",
        "ruta_auditada": ruta_objetivo,
        "fecha": _fecha_actual(),
        "inventario": {
            tipo: [str(a) for a in archivos]
            for tipo, archivos in inventario.items()
        },
        "hallazgos": hallazgos,
        "urls_externas": urls,
        "puntaje_riesgo": puntaje,
        "veredicto": veredicto,
        "codigo_salida": codigo_salida,
    }

# ---------------------------------------------------------------------------
# Punto de entrada principal
# ---------------------------------------------------------------------------

def main():
    """Función principal: parsea argumentos, orquesta el análisis y reporta."""

    # Ruta al directorio de este script para localizar rules.yaml por defecto.
    directorio_script = pathlib.Path(__file__).parent.resolve()

    parser = argparse.ArgumentParser(
        description="skill-auditor: análisis estático de skills de Claude sin ejecutarlos.",
        epilog="Códigos de salida: 0=LIMPIO, 1=REVISAR, 2=PELIGROSO, 3=ERROR"
    )
    parser.add_argument(
        "ruta",
        help="Ruta a la carpeta del skill o a un SKILL.md suelto."
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emitir resultado en formato JSON (útil para CI/pipelines)."
    )
    parser.add_argument(
        "--rules",
        default=str(directorio_script / "rules.yaml"),
        metavar="ARCHIVO",
        help="Ruta a un archivo rules.yaml alternativo."
    )
    args = parser.parse_args()

    # --- Validar ruta objetivo ---
    ruta_objetivo = pathlib.Path(args.ruta).resolve()
    if not ruta_objetivo.exists():
        msg = f"[ERROR] La ruta no existe: {args.ruta}"
        if args.json:
            print(json.dumps({"error": msg}))
        else:
            print(msg)
        sys.exit(3)

    # --- Cargar reglas ---
    reglas = cargar_reglas(args.rules)

    # --- Inventariar archivos ---
    inventario = inventariar_archivos(ruta_objetivo)
    todos_los_archivos = [a for grupo in inventario.values() for a in grupo]

    # --- Acumuladores globales ---
    todos_hallazgos = []
    todas_las_urls  = []

    # --- Procesar cada archivo ---
    for archivo in todos_los_archivos:
        lineas, error = leer_archivo_seguro(archivo)

        if error:
            # Registrar el error como hallazgo informativo.
            todos_hallazgos.append({
                "categoria": "meta",
                "severidad": "info",
                "archivo": str(archivo),
                "linea": 0,
                "regla_id": "META-01",
                "descripcion": f"No se pudo leer el archivo: {error}",
                "fragmento": "",
            })
            continue

        # Para SKILL.md: procesar frontmatter y allowed-tools.
        if archivo.name.upper() == "SKILL.MD":
            frontmatter = extraer_frontmatter(lineas)
            hallazgos_tools = auditar_allowed_tools(frontmatter, archivo)
            todos_hallazgos.extend(hallazgos_tools)

        # Aplicar motor de reglas regex al contenido del archivo.
        hallazgos_archivo, urls_archivo = aplicar_reglas(lineas, reglas, archivo)
        todos_hallazgos.extend(hallazgos_archivo)

        # Añadir URLs únicas al acumulador global.
        for url in urls_archivo:
            if url not in todas_las_urls:
                todas_las_urls.append(url)

    # --- Calcular veredicto ---
    puntaje, veredicto, codigo_salida = calcular_veredicto(todos_hallazgos)

    # --- Emitir reporte ---
    if args.json:
        resultado = construir_json(
            ruta_objetivo=str(ruta_objetivo),
            inventario=inventario,
            hallazgos=todos_hallazgos,
            urls=todas_las_urls,
            puntaje=puntaje,
            veredicto=veredicto,
            codigo_salida=codigo_salida,
        )
        print(json.dumps(resultado, indent=2, ensure_ascii=False))
    else:
        imprimir_reporte(
            ruta_objetivo=str(ruta_objetivo),
            inventario=inventario,
            hallazgos=todos_hallazgos,
            urls=todas_las_urls,
            puntaje=puntaje,
            veredicto=veredicto,
        )

    sys.exit(codigo_salida)


if __name__ == "__main__":
    main()
