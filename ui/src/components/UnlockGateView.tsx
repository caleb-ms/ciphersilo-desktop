import { useState } from "react";
import { AlertTriangle, KeyRound, Loader2, Shield } from "lucide-react";
import { errorMessage } from "../lib/helpers";
import { ipc, type BootstrapState } from "../lib/ipc";
import { PasswordInput } from "./PasswordInput";

interface UnlockGateViewProps {
  bootstrap: BootstrapState;
  onUnlocked: (nextState: BootstrapState) => void;
  onSwitchBucket: () => void;
}

export function UnlockGateView({
  bootstrap,
  onUnlocked,
  onSwitchBucket,
}: UnlockGateViewProps) {
  const [tab, setTab] = useState<"passphrase" | "recovery">("passphrase");
  const [passphrase, setPassphrase] = useState("");
  const [mnemonic, setMnemonic] = useState("");
  const [rememberInKeyring, setRememberInKeyring] = useState(true);
  const [rebuildIndex, setRebuildIndex] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const next =
        tab === "passphrase"
          ? await ipc.unlockWithPassphrase(
              passphrase,
              rememberInKeyring,
              rebuildIndex,
            )
          : await ipc.unlockWithRecovery(
              mnemonic,
              rememberInKeyring,
              rebuildIndex,
            );
      setPassphrase("");
      setMnemonic("");
      onUnlocked(next);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="centered-shell">
      <section className="auth-card auth-card--narrow">
        <div className="brand-header">
          <div className="brand-mark">
            <Shield size={22} />
          </div>
          <div>
            <h1 style={{ margin: 0, fontSize: "1.3rem" }}>Unlock Vault</h1>
            <p className="muted" style={{ margin: 0, fontSize: "0.8rem" }}>
              Bucket:{" "}
              <span className="mono">{bootstrap.bucketName ?? "—"}</span>
            </p>
          </div>
        </div>

        <div className="tabs" role="tablist">
          <button
            type="button"
            role="tab"
            aria-selected={tab === "passphrase"}
            className={`tab ${tab === "passphrase" ? "active" : ""}`}
            onClick={() => {
              setTab("passphrase");
              setError(null);
            }}
          >
            Passphrase
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "recovery"}
            className={`tab ${tab === "recovery" ? "active" : ""}`}
            onClick={() => {
              setTab("recovery");
              setError(null);
            }}
          >
            24-Word Recovery Key
          </button>
        </div>

        {error && (
          <div
            className="banner banner-error"
            style={{ marginBottom: "1rem" }}
            role="alert"
          >
            <AlertTriangle size={16} style={{ flexShrink: 0, marginTop: 2 }} />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={(e) => void handleSubmit(e)}>
          {tab === "passphrase" ? (
            <div className="field" style={{ marginBottom: "0.95rem" }}>
              <label htmlFor="unlock-passphrase">Vault Passphrase</label>
              <PasswordInput
                id="unlock-passphrase"
                className="input"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder="Enter your vault passphrase"
                autoFocus
                required
              />
            </div>
          ) : (
            <div className="field" style={{ marginBottom: "0.95rem" }}>
              <label htmlFor="unlock-mnemonic">24-Word BIP39 Recovery Key</label>
              <textarea
                id="unlock-mnemonic"
                className="textarea mono"
                value={mnemonic}
                onChange={(e) => setMnemonic(e.target.value)}
                placeholder="Enter all 24 space-separated recovery words"
                autoFocus
                required
              />
            </div>
          )}

          <div className="section-stack" style={{ gap: "0.55rem" }}>
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={rememberInKeyring}
                onChange={(e) => setRememberInKeyring(e.target.checked)}
              />
              <span>Remember in OS keyring</span>
            </label>
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={rebuildIndex}
                onChange={(e) => setRebuildIndex(e.target.checked)}
              />
              <span>Rebuild local index from bucket</span>
            </label>
          </div>

          <button
            type="submit"
            className="btn btn-primary"
            style={{ width: "100%", marginTop: "1.2rem" }}
            disabled={busy}
          >
            {busy ? (
              <Loader2 size={15} className="spin" />
            ) : (
              <KeyRound size={15} />
            )}
            Unlock Vault
          </button>
        </form>

        <div style={{ marginTop: "1rem", textAlign: "center" }}>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={onSwitchBucket}
          >
            Switch bucket
          </button>
        </div>
      </section>
    </main>
  );
}
