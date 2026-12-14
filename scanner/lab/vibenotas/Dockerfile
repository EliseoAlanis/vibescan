# Sirve el build de vibenotas con nginx. El build se hace en el host (`npm run build`), que hornea
# VITE_SUPABASE_URL y VITE_SUPABASE_ANON_KEY desde .env.local. La imagen solo copia dist/.
FROM nginx:1.27-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY dist/ /usr/share/nginx/html/
