import { createClient } from "@supabase/supabase-js";

// Se hornean en el build desde .env.local (solo la clave anon/publishable, nunca la service_role).
const url = import.meta.env.VITE_SUPABASE_URL;
const anonKey = import.meta.env.VITE_SUPABASE_ANON_KEY;

export const supabase = createClient(url, anonKey);
