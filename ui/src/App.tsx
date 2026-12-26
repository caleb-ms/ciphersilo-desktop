export function App() {
  return (
    <main className="shell">
      <section className="card">
        <div className="badge">Milestone D0 · Scaffold</div>
        <h1>CipherSilo Desktop</h1>
        <p>
          Zero-knowledge encrypted cloud storage built with Rust and Tauri v2,
          compatible with CipherSilo Android (v1.0.1).
        </p>
        <dl className="meta">
          <div>
            <dt>Format Version</dt>
            <dd>v1</dd>
          </div>
          <div>
            <dt>Cipher Suite</dt>
            <dd>xchacha20poly1305-argon2id-blake3-v1</dd>
          </div>
        </dl>
      </section>
    </main>
  );
}
