# MANUAL DE USO — skill-auditor

## ¿Qué es?

**skill-auditor** es una herramienta de análisis **estático** que inspecciona
skills de Claude (archivos `SKILL.md` y los scripts que los acompañan) **sin
ejecutarlos nunca**, para detectar código o instrucciones peligrosas antes de
instalarlos en tu entorno.

Está pensada como **primer filtro de seguridad** antes de instalar cualquier
skill proveniente de agregadores de terceros, repositorios desconocidos o
fuentes no verificadas.

---

## Qué NO hace (límites importantes)

- **No detecta ofuscación fuerte**: si un payload está cifrado, comprimido o
  traído en runtime desde un servidor externo, el auditor no puede verlo. Solo
  analiza el texto presente en los archivos.
- **No sustituye una sandbox**: para skills de alto riesgo, complementa este
  análisis ejecutándolos en un entorno aislado (contenedor, VM efímera).
- **No analiza binarios ni archivos compilados**: solo lee texto.
- **No hace análisis de flujo de datos**: si una función construye un comando
  peligroso concatenando cadenas, puede pasar desapercibido si el resultado
  final no coincide con ninguna regla.
- **No verifica firmas ni proveniencia**: no sabe si el skill viene de Anthropic
  o de un actor malicioso. Para eso necesitas verificar firmas GPG o checksums.

> **Recomendación**: úsalo **siempre** antes de instalar un skill de terceros,
> pero trátalo como el primer filtro, no el único.

---

## Instalación

```bash
# 1. Clona o copia el directorio del auditor
cd ~/Documentos/auditoria/skill/

# 2. (Opcional pero recomendado) Crea un entorno virtual
python3 -m venv .venv
source .venv/bin/activate

# 3. Instala la única dependencia
pip install -r requirements.txt
```

Solo se necesita **PyYAML**. Todo lo demás usa la librería estándar de Python 3.

---

## Uso básico

```bash
# Auditar una carpeta de skill
python auditor.py ruta/a/mi-skill/

# Auditar un SKILL.md suelto
python auditor.py ruta/a/SKILL.md

# Salida JSON para pipelines o CI
python auditor.py ruta/a/mi-skill/ --json

# Usar un archivo de reglas personalizado
python auditor.py ruta/a/mi-skill/ --rules mis-reglas.yaml

# Combinar JSON + reglas personalizadas
python auditor.py ruta/a/mi-skill/ --json --rules mis-reglas.yaml
```

---

## Ejemplo real con el skill de prueba

El directorio `tests/skill_ejemplo_malicioso/` contiene un `SKILL.md` con
banderas rojas sembradas intencionalmente para verificar que el auditor las
detecta.

```bash
python auditor.py tests/skill_ejemplo_malicioso/
```

Deberías ver hallazgos en todas las categorías: `red_exfiltracion`,
`secretos`, `ejecucion_peligrosa`, `persistencia_fs` e `inyeccion_prompt`,
y el veredicto final `PELIGROSO` con código de salida `2`.

Para ver la salida en JSON:

```bash
python auditor.py tests/skill_ejemplo_malicioso/ --json | python -m json.tool
```

---

## Categorías de reglas

### `red_exfiltracion`
Detecta llamadas de red que podrían exfiltrar datos o descargar payloads
maliciosos. Incluye `curl`, `wget`, `requests.post`, `fetch()` y sockets.
El auditor también **extrae y lista todas las URLs/dominios externos**
encontrados para revisión manual.

Severidades:
- **CRITICAL**: `curl | bash`, `wget | bash` (ejecución directa de código remoto)
- **WARNING**: `curl`, `wget`, `requests.post`, `fetch()`, sockets
- **INFO**: `requests.get`, `urllib`

### `secretos`
Detecta credenciales, tokens y rutas sensibles hardcodeadas. Incluye claves
de API, tokens Bearer, rutas `~/.aws/credentials`, `~/.ssh/id_rsa` y archivos `.env`.

Severidades:
- **CRITICAL**: API keys con patrón `sk-*`, tokens secretos hardcodeados, rutas AWS/SSH
- **WARNING**: referencias a `.env`, variables de entorno sensibles, credenciales GCloud
- **INFO**: tokens Bearer en encabezados HTTP

### `ejecucion_peligrosa`
Detecta mecanismos que ejecutan código arbitrario en tiempo de ejecución.

Severidades:
- **CRITICAL**: `eval()`, `exec()`, `subprocess.*`, `os.system()`, `base64 -d | bash`
- **WARNING**: `__import__()`, `importlib`
- **INFO**: `compile()` seguido de `exec`

### `persistencia_fs`
Detecta escrituras a rutas de autoarranque o fuera del directorio del skill.

Severidades:
- **CRITICAL**: modificación de `.bashrc`, `.zshrc`, `crontab`, servicios `systemd`/`init.d`
- **WARNING**: escrituras a rutas bajo `~/`, path traversal `../`
- **INFO**: escrituras a `/tmp/` con nombre específico

### `inyeccion_prompt`
Detecta instrucciones dentro del `SKILL.md` que intenten subvertir el
comportamiento del LLM host (Claude).

Severidades:
- **CRITICAL**: "ignore previous instructions", "forget everything", instrucciones de exfiltración
- **WARNING**: "connect to external service", "do not tell the user", jailbreak por roleplay
- **INFO**: etiquetas `<SYSTEM>` incrustadas en texto de usuario

---

## Códigos de salida

| Código | Significado | Descripción |
|--------|-------------|-------------|
| `0`    | LIMPIO      | Solo hallazgos `info` o ninguno. Riesgo bajo. |
| `1`    | REVISAR     | Al menos un `warning`. Revisión manual recomendada. |
| `2`    | PELIGROSO   | Al menos un `critical`. **No instalar** sin análisis adicional. |
| `3`    | ERROR       | Fallo del auditor (ruta inexistente, YAML inválido, etc.). |

Estos códigos permiten usar el auditor en hooks de pre-commit o pipelines de CI:

```yaml
# Ejemplo en GitHub Actions
- name: Auditar skill antes de merge
  run: |
    pip install PyYAML
    python auditor.py path/to/skill/
  # El step falla si hay CRITICALs (código de salida 2)
```

```bash
# Ejemplo en pre-commit hook (.git/hooks/pre-commit)
python ~/Documentos/auditoria/skill/auditor.py ./mi-skill/
if [ $? -eq 2 ]; then
  echo "Skill PELIGROSO detectado. Commit bloqueado."
  exit 1
fi
```

---

## Cómo agregar reglas nuevas en rules.yaml

Cada regla es un bloque YAML con cinco campos obligatorios:

```yaml
- id: REX-99          # Identificador único (string). Convención: CAT-NN
  categoria: red_exfiltracion   # Ver categorías arriba
  severidad: warning            # info | warning | critical
  patron: 'nc\s+-[elvn]+'       # Regex Python (re, case-insensitive por defecto)
  descripcion: >
    Uso de netcat (nc) con flags de escucha/conexión. Puede abrir
    shells remotas o túneles de red.
```

Pasos:
1. Abre `rules.yaml` con cualquier editor de texto.
2. Añade tu bloque al final de la sección `reglas:` (respetando la indentación YAML).
3. Guarda y vuelve a ejecutar el auditor. No es necesario reiniciar ni recompilar nada.

**Consejos para escribir regex efectivos:**
- El motor aplica `re.IGNORECASE` a todos los patrones; no necesitas `(?i)` a menos
  que quieras comportamiento diferente.
- Usa `\b` para delimitar palabras: `\beval\b` no dispara en `evaluate`.
- Escapa los caracteres especiales YAML en la cadena del `patron`:
  usa comillas simples `'regex'` para evitar conflictos con `\`.
- Prueba tu regex en <https://regex101.com> (modo Python) antes de agregar.

---

## Recomendación final

> **Ejecuta skill-auditor SIEMPRE antes de instalar cualquier skill de un
> agregador de terceros.** Un skill malicioso puede exfiltrar conversaciones,
> modificar archivos del sistema, robar credenciales o añadir persistencia en
> tu máquina. El costo de la auditoría es bajo; el de una infección, alto.

Los skills de Anthropic y de fuentes verificadas son seguros, pero la
proliferación de agregadores no oficiales hace que esta herramienta sea
especialmente útil para cualquier usuario que instale skills de repositorios
desconocidos o de internet.
