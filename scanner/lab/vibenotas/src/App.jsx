import { useEffect, useState } from "react";
import { supabase } from "./supabase.js";

const SECCIONES = ["Notas", "Diario", "Tareas", "Facturas", "Planes"];

function Login() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");

  async function entrar(e) {
    e.preventDefault();
    setError("");
    const { error } = await supabase.auth.signInWithPassword({ email, password });
    if (error) setError(error.message);
  }

  return (
    <form className="card login" onSubmit={entrar}>
      <h1>vibenotas</h1>
      <p className="muted">Tus notas, tu diario y tus facturas en un solo lugar.</p>
      <input type="email" placeholder="Email" value={email} onChange={(e) => setEmail(e.target.value)} />
      <input type="password" placeholder="Contraseña" value={password} onChange={(e) => setPassword(e.target.value)} />
      <button type="submit">Entrar</button>
      {error && <p className="error">{error}</p>}
    </form>
  );
}

function Notas() {
  const [notas, setNotas] = useState([]);
  const [titulo, setTitulo] = useState("");

  async function cargar() {
    const { data } = await supabase.from("notas").select("*").order("created_at", { ascending: false });
    setNotas(data ?? []);
  }

  async function agregar(e) {
    e.preventDefault();
    if (!titulo.trim()) return;
    await supabase.from("notas").insert({ titulo });
    setTitulo("");
    cargar();
  }

  useEffect(() => {
    cargar();
  }, []);

  return (
    <section>
      <form className="row" onSubmit={agregar}>
        <input placeholder="Nueva nota" value={titulo} onChange={(e) => setTitulo(e.target.value)} />
        <button type="submit">Agregar</button>
      </form>
      <ul>
        {notas.map((n) => (
          <li key={n.id}>
            <strong>{n.titulo}</strong>
            <span className="muted"> {n.contenido}</span>
          </li>
        ))}
      </ul>
    </section>
  );
}

function Diario() {
  const [entradas, setEntradas] = useState([]);

  useEffect(() => {
    supabase
      .from("diario")
      .select("*")
      .order("fecha", { ascending: false })
      .then(({ data }) => setEntradas(data ?? []));
  }, []);

  return (
    <ul>
      {entradas.map((d) => (
        <li key={d.id}>
          <span className="muted">{d.fecha}</span> {d.texto}
        </li>
      ))}
    </ul>
  );
}

function Tareas() {
  const [tareas, setTareas] = useState([]);

  async function cargar() {
    const { data } = await supabase.from("tareas").select("*");
    setTareas(data ?? []);
  }

  async function alternar(t) {
    await supabase.from("tareas").update({ hecha: !t.hecha }).eq("id", t.id);
    cargar();
  }

  useEffect(() => {
    cargar();
  }, []);

  return (
    <ul>
      {tareas.map((t) => (
        <li key={t.id}>
          <label>
            <input type="checkbox" checked={t.hecha} onChange={() => alternar(t)} /> {t.titulo}
          </label>
        </li>
      ))}
    </ul>
  );
}

function DetalleFactura({ id, volver }) {
  const [factura, setFactura] = useState(null);

  useEffect(() => {
    // El detalle se pide a la función ver_factura por id.
    supabase.rpc("ver_factura", { factura_id: id }).then(({ data }) => setFactura(data?.[0] ?? null));
  }, [id]);

  if (!factura) return <p className="muted">Cargando...</p>;
  return (
    <div className="card">
      <button className="link" onClick={volver}>
        ← Volver
      </button>
      <h3>{factura.cliente}</h3>
      <p>Monto: ${factura.monto}</p>
      <p>Estado: {factura.estado}</p>
    </div>
  );
}

function Facturas() {
  const [facturas, setFacturas] = useState([]);
  const [abierta, setAbierta] = useState(null);

  useEffect(() => {
    supabase
      .from("facturas")
      .select("id, cliente, monto, estado")
      .then(({ data }) => setFacturas(data ?? []));
  }, []);

  if (abierta) return <DetalleFactura id={abierta} volver={() => setAbierta(null)} />;
  return (
    <ul>
      {facturas.map((f) => (
        <li key={f.id}>
          <button className="link" onClick={() => setAbierta(f.id)}>
            {f.cliente}
          </button>
          <span className="muted"> ${f.monto} · {f.estado}</span>
        </li>
      ))}
    </ul>
  );
}

function Planes() {
  const [planes, setPlanes] = useState([]);

  useEffect(() => {
    supabase
      .from("planes")
      .select("*")
      .order("precio")
      .then(({ data }) => setPlanes(data ?? []));
  }, []);

  return (
    <ul>
      {planes.map((p) => (
        <li key={p.id}>
          <strong>{p.nombre}</strong> <span className="muted">${p.precio}/mes</span>
        </li>
      ))}
    </ul>
  );
}

const VISTAS = { Notas, Diario, Tareas, Facturas, Planes };

export default function App() {
  const [session, setSession] = useState(null);
  const [seccion, setSeccion] = useState("Notas");

  useEffect(() => {
    supabase.auth.getSession().then(({ data }) => setSession(data.session));
    const { data } = supabase.auth.onAuthStateChange((_event, s) => setSession(s));
    return () => data.subscription.unsubscribe();
  }, []);

  if (!session) return <Login />;

  const Vista = VISTAS[seccion];
  return (
    <main>
      <header>
        <h2>vibenotas</h2>
        <nav>
          {SECCIONES.map((s) => (
            <button key={s} className={s === seccion ? "activo" : ""} onClick={() => setSeccion(s)}>
              {s}
            </button>
          ))}
        </nav>
        <button className="link" onClick={() => supabase.auth.signOut()}>
          Salir
        </button>
      </header>
      <Vista key={seccion} />
    </main>
  );
}
