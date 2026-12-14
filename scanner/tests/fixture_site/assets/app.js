// FIXTURE DE PRUEBAS: todas las claves de este archivo son FALSAS
// (formato válido, sin valor real). Sirven para verificar que vibescan las detecta.

const STRIPE_SECRET_KEY = "sk_live_51FAKEfakeKEYforTESTSonly0000NotReal";
const AWS_ACCESS_KEY_ID = "AKIAFAKEEXAMPLE12345";
const aws_secret_access_key = "FAKEfakeFAKEfake/NOTreal+TESTonly0000000";
const SUPABASE_SERVICE_ROLE_KEY = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImZha2Vwcm9qZWN0cmVmMDAwIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImlhdCI6MTcwMDAwMDAwMCwiZXhwIjoyMDAwMDAwMDAwfQ.FAKEsignatureNOTvalid0000FAKEsignatureNOTvalid00";

const firebaseConfig = {
  apiKey: "AIzaSyFAKEfakeFAKEfakeTESTonly000000000",
  projectId: "fake-project",
};

const ADMIN_TOKEN = "q8Zr4Lw2Xv9Tn1Kp7Ys3Hd6Fb0Mc5Je";

const PRIVATE_KEY = `-----BEGIN RSA PRIVATE KEY-----
FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE
NOTAREALKEYNOTAREALKEYNOTAREALKEYNOTAREALKEYNOTAREALKEY00000000
-----END RSA PRIVATE KEY-----`;

// Script de terceros que el código agrega mientras corre (como loadStripe() de @stripe/stripe-js):
// el chequeo de SRI debe marcarlo. La URL de la API de Stripe no es un script: no debe marcarse.
const STRIPE_JS_URL = "https://js.stripe.com/v3";
const STRIPE_API_URL = "https://api.stripe.com/v1/payment_intents";

export function loadStripeJs() {
  const s = document.createElement("script");
  s.src = STRIPE_JS_URL;
  document.head.appendChild(s);
  return STRIPE_API_URL;
}

export function init() {
  console.log("fixture", firebaseConfig.projectId, STRIPE_SECRET_KEY.length, AWS_ACCESS_KEY_ID.length,
    aws_secret_access_key.length, SUPABASE_SERVICE_ROLE_KEY.length, ADMIN_TOKEN.length, PRIVATE_KEY.length);
}
