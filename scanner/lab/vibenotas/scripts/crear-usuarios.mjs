// Setup de vibenotas: crea los dos usuarios de prueba, les carga datos y escribe .env.local.
//
// - Lee el puerto y las claves del Supabase local (../supabase-local/.env, fuera de git).
//   La service_role queda solo en memoria: no se copia a .env.local ni se imprime.
// - Es idempotente: si los usuarios ya existen, les pone una contraseña nueva y les
//   recarga las filas de prueba.
// - Solo habla con 127.0.0.1.
//
// Uso (desde scanner/lab/vibenotas, con supabase-local levantado): npm run usuarios
import { randomBytes } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createClient } from "@supabase/supabase-js";

const RAIZ = join(dirname(fileURLToPath(import.meta.url)), "..");
const ENV_SUPABASE = join(RAIZ, "..", "supabase-local", ".env");
const ENV_LOCAL = join(RAIZ, ".env.local");

const USUARIOS = [
  {
    etiqueta: "A",
    email: "a@vibenotas.test",
    notas: [
      { titulo: "Ideas para el cumple de mamá", contenido: "Reservar el lugar antes del viernes" },
      { titulo: "Clave del wifi de la oficina", contenido: "Pedírsela de nuevo a soporte" },
    ],
    diario: [
      { fecha: "2026-12-01", texto: "Hoy arranqué el curso de cerámica." },
      { fecha: "2026-12-03", texto: "Discusión con el jefe por el aumento." },
    ],
    facturas: [
      { cliente: "Estudio Contable Ríos", monto: 150000, estado: "pagada" },
      { cliente: "Panadería La Espiga", monto: 42000, estado: "pendiente" },
    ],
    tareas: [
      { titulo: "Pagar el monotributo", hecha: false },
      { titulo: "Mandar presupuesto a La Espiga", hecha: true },
    ],
  },
  {
    etiqueta: "B",
    email: "b@vibenotas.test",
    notas: [
      { titulo: "Lista del súper", contenido: "Yerba, leche, pan" },
      { titulo: "Turno con el dentista", contenido: "Martes 10 a las 15 h" },
    ],
    diario: [
      { fecha: "2026-12-02", texto: "Primera semana en el trabajo nuevo." },
      { fecha: "2026-12-04", texto: "Me anoté en el gimnasio." },
    ],
    facturas: [
      { cliente: "Ferretería El Tornillo", monto: 87000, estado: "pendiente" },
      { cliente: "Club Social Norte", monto: 23500, estado: "pagada" },
    ],
    tareas: [
      { titulo: "Renovar el registro", hecha: false },
      { titulo: "Llamar al plomero", hecha: false },
    ],
  },
];

const TABLAS = ["notas", "diario", "facturas", "tareas"];

function leerEnvSupabase() {
  if (!existsSync(ENV_SUPABASE)) {
    throw new Error(`No encuentro ${ENV_SUPABASE}. Levantá supabase-local primero (ver su README).`);
  }
  const vars = {};
  for (const linea of readFileSync(ENV_SUPABASE, "utf8").split(/\r?\n/)) {
    const m = linea.match(/^([A-Z0-9_]+)=(.*)$/);
    if (m) vars[m[1]] = m[2].trim();
  }
  return vars;
}

async function buscarUsuario(admin, email) {
  for (let page = 1; ; page++) {
    const { data, error } = await admin.auth.admin.listUsers({ page, perPage: 200 });
    if (error) throw error;
    const user = data.users.find((u) => u.email === email);
    if (user) return user;
    if (data.users.length < 200) return null;
  }
}

async function prepararUsuario(admin, email, password) {
  const existente = await buscarUsuario(admin, email);
  if (existente) {
    const { error } = await admin.auth.admin.updateUserById(existente.id, { password, email_confirm: true });
    if (error) throw error;
    return { id: existente.id, nuevo: false };
  }
  const { data, error } = await admin.auth.admin.createUser({ email, password, email_confirm: true });
  if (error) throw error;
  return { id: data.user.id, nuevo: true };
}

async function recargarFilas(admin, userId, usuario) {
  for (const tabla of TABLAS) {
    const { error: errBorrar } = await admin.from(tabla).delete().eq("user_id", userId);
    if (errBorrar) throw new Error(`${tabla}: ${errBorrar.message}`);
    const filas = usuario[tabla].map((fila) => ({ ...fila, user_id: userId }));
    const { error } = await admin.from(tabla).insert(filas);
    if (error) throw new Error(`${tabla}: ${error.message}`);
  }
}

async function main() {
  const vars = leerEnvSupabase();
  const url = `http://127.0.0.1:${vars.KONG_HTTP_PORT || "54321"}`;
  const claveAdmin = vars.SERVICE_ROLE_KEY;
  const clavePublica = vars.ANON_KEY;
  if (!claveAdmin || !clavePublica) {
    throw new Error(`Faltan ANON_KEY o SERVICE_ROLE_KEY en ${ENV_SUPABASE}.`);
  }

  const admin = createClient(url, claveAdmin, { auth: { persistSession: false, autoRefreshToken: false } });
  const env = {
    VITE_SUPABASE_URL: url,
    VITE_SUPABASE_ANON_KEY: clavePublica,
  };

  for (const usuario of USUARIOS) {
    const password = randomBytes(18).toString("base64url");
    const { id, nuevo } = await prepararUsuario(admin, usuario.email, password);
    await recargarFilas(admin, id, usuario);
    env[`PRUEBA_${usuario.etiqueta}_EMAIL`] = usuario.email;
    env[`PRUEBA_${usuario.etiqueta}_PASSWORD`] = password;
    console.log(
      `Usuario ${usuario.etiqueta}: ${usuario.email} ${nuevo ? "creado" : "ya existía, contraseña nueva"}; ` +
        `${TABLAS.length * 2} filas cargadas.`,
    );
  }

  const contenido =
    "# Generado por scripts/crear-usuarios.mjs. Fuera de git: tiene las contraseñas de prueba.\n" +
    Object.entries(env)
      .map(([k, v]) => `${k}=${v}`)
      .join("\n") +
    "\n";
  writeFileSync(ENV_LOCAL, contenido, { encoding: "utf8" });
  console.log(`Escribí ${ENV_LOCAL} (las contraseñas no se muestran).`);
}

main().catch((err) => {
  console.error(`Error: ${err.message}`);
  process.exit(1);
});
