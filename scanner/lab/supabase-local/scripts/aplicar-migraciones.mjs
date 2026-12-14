// Aplica las migraciones SQL de una app (supabase/migrations/*.sql) al Supabase local y, la primera
// vez, su supabase/seed.sql. Corre psql adentro del contenedor de la base (`docker compose exec`):
// la base no está publicada. No ejecuta nada más del repo de la app (ni config.toml, ni hooks).
//
// Lleva la cuenta en supabase_migrations.schema_migrations, como el CLI: una migración ya aplicada
// no se repite. El seed corre solo si en esta corrida se aplicó alguna migración (base nueva),
// salvo --sin-seed.
//
// Uso (desde scanner/lab/supabase-local): node scripts/aplicar-migraciones.mjs <carpeta-de-la-app> [--sin-seed]
import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const RAIZ = join(dirname(fileURLToPath(import.meta.url)), "..");
const COMPOSE = join(RAIZ, "docker-compose.yml");

function psql(sql, { singleTransaction = false, quiet = false } = {}) {
  const args = ["compose", "-f", COMPOSE, "exec", "-T", "db", "psql", "-v", "ON_ERROR_STOP=1", "--no-psqlrc",
    "-h", "127.0.0.1", "-U", "postgres", "-d", "postgres"];
  if (singleTransaction) args.push("--single-transaction");
  if (quiet) args.push("-qtA");
  const res = spawnSync("docker", args, { input: sql, encoding: "utf8" });
  if (res.status !== 0) {
    throw new Error(`psql falló (código ${res.status}):\n${res.stderr || res.stdout}`);
  }
  return res.stdout;
}

const app = process.argv[2] && !process.argv[2].startsWith("--") ? resolve(process.argv[2]) : null;
if (!app) {
  console.error("Uso: node scripts/aplicar-migraciones.mjs <carpeta-de-la-app> [--sin-seed]");
  process.exit(2);
}
const dirMigraciones = join(app, "supabase", "migrations");
if (!existsSync(dirMigraciones)) {
  console.error(`No encuentro ${dirMigraciones}.`);
  process.exit(2);
}

psql(`
  create schema if not exists supabase_migrations;
  create table if not exists supabase_migrations.schema_migrations (
    version text primary key,
    statements text[],
    name text
  );
`, { quiet: true });

const aplicadas = new Set(
  psql("select version from supabase_migrations.schema_migrations;", { quiet: true })
    .split(/\r?\n/)
    .map((v) => v.trim())
    .filter(Boolean),
);

const archivos = readdirSync(dirMigraciones).filter((f) => f.endsWith(".sql")).sort();
let nuevas = 0;
for (const archivo of archivos) {
  const version = archivo.split("_")[0];
  if (aplicadas.has(version)) {
    console.log(`Ya aplicada: ${archivo}`);
    continue;
  }
  const sql = readFileSync(join(dirMigraciones, archivo), "utf8");
  const nombre = basename(archivo, ".sql").slice(version.length + 1);
  const registro = `\ninsert into supabase_migrations.schema_migrations (version, name) values ('${version.replace(/'/g, "''")}', '${nombre.replace(/'/g, "''")}');\n`;
  psql(sql + registro, { singleTransaction: true, quiet: true });
  console.log(`Aplicada: ${archivo}`);
  nuevas++;
}

const seed = join(app, "supabase", "seed.sql");
if (nuevas > 0 && existsSync(seed) && !process.argv.includes("--sin-seed")) {
  psql(readFileSync(seed, "utf8"), { singleTransaction: true, quiet: true });
  console.log("Seed aplicado: supabase/seed.sql");
}

// Que PostgREST vea las tablas nuevas sin reiniciarlo.
psql("notify pgrst, 'reload schema';", { quiet: true });
console.log(`Listo: ${nuevas} migración(es) nueva(s).`);
