# Reenviador TCP sin lógica para las herramientas de la Fase 2 (ZAP, Nuclei).
# Escucha en la red interna (sin salida) y reenvía todo al proxy de vibescan en el host
# (host.docker.internal:PROXY_PORT). El alcance, los métodos, el ritmo y el log los decide el
# proxy (vibescan/proxy.py), no este contenedor.
FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
RUN apk add --no-cache socat && adduser -D -H relay
USER relay
EXPOSE 8080
# backlog=256: la cola de conexiones por defecto de socat es 5, y Nuclei abre muchas a la vez (una por pedido).
# Con la cola llena, Linux descarta el handshake en silencio: el cliente retransmite y la conexión entra tarde o
# no entra antes del timeout de la herramienta. Medido en una corrida de DVWA: 72 descartes (ListenOverflows).
ENTRYPOINT ["sh", "-c", "exec socat TCP-LISTEN:8080,fork,reuseaddr,backlog=256 TCP:host.docker.internal:${PROXY_PORT:?falta PROXY_PORT}"]
