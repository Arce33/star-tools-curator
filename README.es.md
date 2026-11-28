<p align="center"><img src="assets/demo.gif" alt="Grabación de terminal: comprobación de procedencia de un repo limpio y escaneo de un plugin malicioso de prueba." width="900"></p>

# star-tools-curator

**Una skill de Claude que revisa la seguridad de tus estrellas de GitHub sin ejecutarlas e instala solo las útiles que apruebes.**

```bash
claude plugin install star-tools-curator --marketplace Arce33/star-tools-curator
```

[Demo en vivo](https://arce33.github.io/star-tools-curator/): el informe real que genera el escáner sobre un plugin malicioso de prueba.

**Tus estrellas de GitHub son una lista de pendientes y un riesgo de cadena de suministro. Esta skill las convierte en herramientas que Claude usa de verdad, y deja fuera las que no deberías instalar.**

Le das estrella a un repo, te olvidas, y seis meses después pegas su `curl | sh` en una terminal. O instalas un plugin de Claude con un hook que ve cada comando que ejecuta Claude. `star-tools-curator` repasa tus estrellas contigo:

1. **Reúne** tus estrellas, una de tus Listas, las estrellas de otra persona, los repos enlazados desde una lista *awesome* o un único repo.
2. **Las cruza** con los proyectos en los que trabajas y te dice qué solapa con lo que ya tienes.
3. **Comprueba la procedencia**: repos transferidos a cuentas recién creadas y paquetes de npm o PyPI con el mismo nombre pero de otro autor.
4. **Audita en estático**, sin ejecutar nada: hooks, servidores MCP, instaladores, scripts de instalación, acceso a claves y cookies, instrucciones ocultas en los `SKILL.md` y caracteres invisibles.
5. **Te enseña una tabla** y espera a que apruebes.
6. **Aplica** lo aprobado: instala plugins con el alcance que elijas, copia solo las skills que quieres, apunta en tu `CLAUDE.md` los comandos de las herramientas de línea de comandos y guarda cómo deshacerlo todo.
7. **Vuelve a revisar** un repo cuando cambia después de tu revisión.

Funciona en Claude Code y en Cowork, y en otros agentes que leen skills (Codex, Cursor y más) a través de `npx skills`.

## Instalación

Claude Code, en un comando:

```bash
claude plugin install star-tools-curator --marketplace Arce33/star-tools-curator
```

Cualquier agente que admita skills:

```bash
npx skills add Arce33/star-tools-curator
```

Cowork: descarga `star-tools-curator-<versión>.plugin` de la [última release](https://github.com/Arce33/star-tools-curator/releases/latest) y súbelo en **Cowork > Customize > Plugins > Add > Upload plugin**.

Necesitas `git`, Python 3.10 o superior y la [CLI de GitHub](https://cli.github.com/) con sesión iniciada (`gh auth login`).

## Uso

Pídeselo con tus palabras:

- "Revisa mis estrellas de GitHub y dime qué merece la pena para este proyecto."
- "Repasa mi lista de estrellas 'IA'."
- "¿Instalo github.com/alguien/algun-plugin?"
- "Mira qué repos de awesome-mcp-servers encajan con este proyecto."
- "Deshaz lo que instalaste de mis estrellas."

O llámala directamente: `/star-tools-curator`.

## Seguridad

Solo lee: nunca ejecuta código de los repos que revisa ni instala sus dependencias. Clona sin hooks, sin submódulos, sin LFS y sin binarios, con un límite de tamaño. Trata el contenido de los repos como datos: si un README o un `SKILL.md` trae instrucciones para el agente, las cita en el informe y no las sigue. No instala nada sin tu visto bueno. Y no promete nada: "limpio" significa que no encontró nada preocupante en lo que revisó. Más en [SECURITY.md](SECURITY.md).

## Licencia

MIT. Read in English: [README.md](README.md).
