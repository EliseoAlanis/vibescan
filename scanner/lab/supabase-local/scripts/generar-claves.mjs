// Genera las claves del Supabase local y las escribe en supabase-local/.env (fuera de git).
//
// - JWT_SECRET al azar, y con él se firman (HS256) la clave anon y la service_role.
// - Contraseña al azar para los roles internos de la base.
// - Nunca imprime los valores. No pisa un .env existente salvo con --forzar.
//
// Uso (desde scanner/lab/supabase-local): node scripts/generar-claves.mjs [--forzar]
import { createHmac, randomBytes } from "node:crypto";
import { existsSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const RAIZ = join(dirname(fileURLToPath(import.meta.url)), "..");
const ENV = join(RAIZ, ".env");
const CINCO_ANIOS = 5 * 365 * 24 * 3600;

function b64url(datos) {
  return Buffer.from(datos).toString("base64url");
}

function firmar(payload, secreto) {
  const header = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const cuerpo = b64url(JSON.stringify(payload));
  const firma = createHmac("sha256", secreto).update(`${header}.${cuerpo}`).digest("base64url");
  return `${header}.${cuerpo}.${firma}`;
}

if (existsSync(ENV) && !process.argv.includes("--forzar")) {
  console.error(
    "Ya existe .env. No lo piso: la base ya se inicializó con esa contraseña.\n" +
      "Para empezar de cero: docker compose down -v, y después este script con --forzar.",
  );
  process.exit(1);
}

const jwtSecret = randomBytes(48).toString("base64url");
const iat = Math.floor(Date.now() / 1000);
const claim = (role) => ({ role, iss: "supabase-local", iat, exp: iat + CINCO_ANIOS });

const vars = {
  KONG_HTTP_PORT: "54321",
  SITE_URL: "http://127.0.0.1:4180",
  POSTGRES_PASSWORD: randomBytes(24).toString("hex"),
  JWT_SECRET: jwtSecret,
  ANON_KEY: firmar(claim("anon"), jwtSecret),
  SERVICE_ROLE_KEY: firmar(claim("service_role"), jwtSecret),
};

const contenido =
  "# Generado por scripts/generar-claves.mjs. Fuera de git: tiene las claves del Supabase local.\n" +
  Object.entries(vars)
    .map(([k, v]) => `${k}=${v}`)
    .join("\n") +
  "\n";
writeFileSync(ENV, contenido, { encoding: "utf8" });
console.log(`Escribí ${ENV} (las claves no se muestran).`);
