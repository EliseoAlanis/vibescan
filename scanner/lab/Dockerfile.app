# Imagen genérica para correr una app de terceros (Vite/React) clonada con `vibescan guard`.
# Probada el 2026-12-05 (lab/medicion-fase1.md). Variantes: Dockerfile.app-yarn y Dockerfile.app-bun.
# Se usa ESTE Dockerfile, nunca el del repo: copia el código (sin montar carpetas del host),
# instala sin scripts de npm y corre como usuario no root.
#
#   docker build -f lab/Dockerfile.app -t lab-<app> $env:USERPROFILE/vibescan-lab/apps/<dueño>__<repo>
#   docker run --rm -p 127.0.0.1:4173:4173 --cap-drop ALL --security-opt no-new-privileges `
#     --memory 1g --pids-limit 256 lab-<app>
#
# Ojo: `npm run build` ejecuta código del repo (vite.config, plugins) DENTRO del contenedor,
# con red durante el build. Por eso solo se construye lo que pasó el guard.
FROM node:22-slim

WORKDIR /app
RUN chown node:node /app
COPY --chown=node:node . .
USER node

RUN npm ci --ignore-scripts --no-audit --no-fund \
 && npm run build

EXPOSE 4173
CMD ["npx", "--no-install", "vite", "preview", "--host", "0.0.0.0", "--port", "4173", "--strictPort"]
