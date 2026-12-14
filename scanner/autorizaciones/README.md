# autorizaciones/

Evidencia de las autorizaciones escritas de los objetivos `autorizado` de `targets.yaml`
(mails, contratos o formularios firmados por el dueño del sitio).

**Todo lo que hay en esta carpeta está excluido de git** (salvo este README), porque tiene
datos personales: nombres, mails, firmas.

- En `targets.yaml`, `autorizacion.evidencia` apunta a un archivo de acá, por ejemplo
  `autorizaciones/miapp.com-2026-12-05.pdf`.
- `scan` se niega a correr contra un `autorizado` si ese archivo no existe.
- No guardes acá secretos ni credenciales del cliente.
