# Emuladores de Firebase (Auth + Firestore) para el lab de vibescan.
# firebase-tools fijo; el jar del emulador de Firestore se baja al construir, no al arrancar.
FROM node:22-trixie-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends openjdk-21-jre-headless \
 && rm -rf /var/lib/apt/lists/*

ENV NO_UPDATE_NOTIFIER=1 CI=true
RUN npm install -g --ignore-scripts firebase-tools@15.37.0 \
 && npm cache clean --force

RUN useradd --create-home emu
USER emu
WORKDIR /home/emu/proyecto
RUN firebase setup:emulators:firestore

COPY --chown=emu firebase.json ./firebase.json
COPY --chown=emu reglas-demo.rules ./firestore.rules

# El proyecto es demo-*: así los emuladores no pueden tocar ningún recurso real de Google.
ENV PROYECTO=demo-vibescan
CMD ["sh", "-c", "case \"$PROYECTO\" in demo-*) ;; *) echo 'PROYECTO tiene que empezar con demo-' >&2; exit 1;; esac; exec firebase emulators:start --only auth,firestore --project \"$PROYECTO\""]
