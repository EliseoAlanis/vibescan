// Crea (o actualiza) los dos usuarios de prueba de una app del lab, le carga datos con un SQL propio
// y escribe su .env.local para `vibescan scan --pruebas`. Sirve para apps de terceros (corpus), que no
// traen un script como el de vibenotas.
//
// - Usuarios: a@prueba.test y b@prueba.test, con contraseñas al azar (nunca se imprimen).
// - Datos: si la carpeta tiene seed-prueba.sql, se corre con psql adentro del contenedor de la base,
//   con las variables :'uid_a' y :'uid_b' (los ids de los usuarios). Lo escribe quien mide, leyendo
//   el esquema de la app; no es SQL del repo ajeno. Si usa :'uid_c', se crea también c@prueba.test.
// - La service_role queda solo en memoria. Solo habla con 127.0.0.1 y con `docker compose exec`.
// - Idempotente en los usuarios: si ya existen, les pone una contraseña nueva. El seed tiene que
//   poder repetirse (o correrse sobre una base limpia).
//
// Uso (desde scanner/lab/supabase-local): node scripts/crear-usuarios-prueba.mjs <carpeta> [--sin-seed]
//   <carpeta>/.env.local queda con VITE_SUPABASE_URL, CLAVE_PUBLICA y PRUEBA_{A,B}_{EMAIL,PASSWORD}.
import { randomBytes } from "node:crypto";
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const RAIZ = join(dirname(fileURLToPath(import.meta.url)), "..");
const COMPOSE = join(RAIZ, "docker-compose.yml");
const ENV_SUPABASE = join(RAIZ, ".env");

const carpeta = process.argv[2] && !process.argv[2].startsWith("--") ? resolve(process.argv[2]) : null;
if (!carpeta || !existsSync(carpeta)) {
  console.error("Uso: node scripts/crear-usuarios-prueba.mjs <carpeta-de-la-app> [--sin-seed]");
  process.exit(2);
}

function leerEnv(path) {
  const vars = {};
  for (const linea of readFileSync(path, "utf8").split(/\r?\n/)) {
    const m = linea.match(/^([A-Z0-9_]+)=(.*)$/);
    if (m) vars[m[1]] = m[2].trim();
  }
  return vars;
}

const vars = leerEnv(ENV_SUPABASE);
const URL_API = `http://127.0.0.1:${vars.KONG_HTTP_PORT || "54321"}`;
const ADMIN = vars.SERVICE_ROLE_KEY;
const ANON = vars.ANON_KEY;
if (!ADMIN || !ANON) throw new Error(`Faltan ANON_KEY o SERVICE_ROLE_KEY en ${ENV_SUPABASE}.`);
const headers = { apikey: ADMIN, Authorization: `Bearer ${ADMIN}`, "Content-Type": "application/json" };

async function api(method, path, body) {
  const res = await fetch(`${URL_API}${path}`, { method, headers, body: body ? JSON.stringify(body) : undefined });
  const text = await res.text();
  if (!res.ok) throw new Error(`${method} ${path}: ${res.status} ${text.slice(0, 200)}`);
  return text ? JSON.parse(text) : null;
}

async function buscarUsuario(email) {
  for (let page = 1; ; page++) {
    const data = await api("GET", `/auth/v1/admin/users?page=${page}&per_page=200`);
    const user = data.users.find((u) => u.email === email);
    if (user) return user;
    if (data.users.length < 200) return null;
  }
}

async function prepararUsuario(email, etiqueta, password) {
  const existente = await buscarUsuario(email);
  if (existente) {
    await api("PUT", `/auth/v1/admin/users/${existente.id}`, { password, email_confirm: true });
    return { id: existente.id, nuevo: false };
  }
  // user_metadata: algunos triggers de alta (perfiles) toman el nombre de acá.
  const meta = { username: `prueba_${etiqueta.toLowerCase()}`, full_name: `Prueba ${etiqueta}`,
    display_name: `Prueba ${etiqueta}`, name: `Prueba ${etiqueta}` };
  const user = await api("POST", "/auth/v1/admin/users", { email, password, email_confirm: true, user_metadata: meta });
  return { id: user.id, nuevo: true };
}

function correrSeed(path, uidA, uidB, extra = {}) {
  const args = ["compose", "-f", COMPOSE, "exec", "-T", "db", "psql", "-v", "ON_ERROR_STOP=1", "--no-psqlrc",
    "-h", "127.0.0.1", "-U", "postgres", "-d", "postgres", "--single-transaction", "-q",
    "-v", `uid_a=${uidA}`, "-v", `uid_b=${uidB}`,
    ...Object.entries(extra).flatMap(([k, v]) => ["-v", `${k}=${v}`])];
  const res = spawnSync("docker", args, { input: readFileSync(path, "utf8"), encoding: "utf8" });
  if (res.status !== 0) throw new Error(`El seed falló:\n${res.stderr || res.stdout}`);
}

const env = { VITE_SUPABASE_URL: URL_API, CLAVE_PUBLICA: ANON };
const ids = {};
for (const etiqueta of ["A", "B"]) {
  const email = `${etiqueta.toLowerCase()}@prueba.test`;
  const password = randomBytes(18).toString("base64url");
  const { id, nuevo } = await prepararUsuario(email, etiqueta, password);
  ids[etiqueta] = id;
  env[`PRUEBA_${etiqueta}_EMAIL`] = email;
  env[`PRUEBA_${etiqueta}_PASSWORD`] = password;
  console.log(`Usuario ${etiqueta}: ${email} ${nuevo ? "creado" : "ya existía, contraseña nueva"}.`);
}

const seed = join(carpeta, "seed-prueba.sql");
if (existsSync(seed) && !process.argv.includes("--sin-seed")) {
  // Si el seed usa :'uid_c', se crea un tercer usuario (c@prueba.test) solo para datos: por ejemplo, una
  // conversación de A con alguien que no es B. Su contraseña no se guarda: vibescan no lo usa.
  const extra = {};
  if (readFileSync(seed, "utf8").includes("uid_c")) {
    const { id, nuevo } = await prepararUsuario("c@prueba.test", "C", randomBytes(18).toString("base64url"));
    extra.uid_c = id;
    console.log(`Usuario C: c@prueba.test ${nuevo ? "creado" : "ya existía"} (solo para datos, sin contraseña guardada).`);
  }
  correrSeed(seed, ids.A, ids.B, extra);
  console.log("Datos de prueba cargados (seed-prueba.sql).");
}

writeFileSync(join(carpeta, ".env.local"),
  "# Generado por supabase-local/scripts/crear-usuarios-prueba.mjs. Fuera de git: contraseñas de prueba.\n" +
    Object.entries(env).map(([k, v]) => `${k}=${v}`).join("\n") + "\n", { encoding: "utf8" });
console.log(`Escribí ${join(carpeta, ".env.local")} (las contraseñas no se muestran).`);
