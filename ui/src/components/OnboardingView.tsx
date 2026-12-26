import { useEffect, useState } from "react";
import {
  Check,
  Copy,
  KeyRound,
  Loader2,
  ShieldCheck,
  AlertTriangle,
} from "lucide-react";
import { errorMessage } from "../lib/helpers";
import {
  ipc,
  type AddressingStyle,
  type InitVaultResultDto,
  type PassphraseStrengthDto,
  type ProbeResultDto,
  type ProviderPreset,
} from "../lib/ipc";

interface OnboardingViewProps {
  onVaultInitialized: () => Promise<void>;
  onExistingVaultDetected: () => Promise<void>;
  onBackToLocked?: () => void;
}

const PRESETS: {
  id: ProviderPreset;
  name: string;
  subtitle: string;
  defaultRegion: string;
  defaultAddressing: AddressingStyle;
}[] = [
  {
    id: "CloudflareR2",
    name: "Cloudflare R2",
    subtitle: "Zero egress fees",
    defaultRegion: "auto",
    defaultAddressing: "PathStyle",
  },
  {
    id: "BackblazeB2",
    name: "Backblaze B2",
    subtitle: "S3-compatible API",
    defaultRegion: "us-west-004",
    defaultAddressing: "VirtualHosted",
  },
  {
    id: "AwsS3",
    name: "AWS S3",
    subtitle: "Standard S3",
    defaultRegion: "us-east-1",
    defaultAddressing: "VirtualHosted",
  },
  {
    id: "CustomS3",
    name: "Custom / MinIO",
    subtitle: "Self-hosted S3",
    defaultRegion: "us-east-1",
    defaultAddressing: "PathStyle",
  },
];

export function OnboardingView({
  onVaultInitialized,
  onExistingVaultDetected,
  onBackToLocked,
}: OnboardingViewProps) {
  const [step, setStep] = useState<"connect" | "create" | "recovery">(
    "connect",
  );
  const [preset, setPreset] = useState<ProviderPreset>("CloudflareR2");
  const [accountId, setAccountId] = useState("");
  const [endpointUrl, setEndpointUrl] = useState("");
  const [region, setRegion] = useState("auto");
  const [bucketName, setBucketName] = useState("");
  const [addressingStyle, setAddressingStyle] =
    useState<AddressingStyle>("PathStyle");
  const [accessKeyId, setAccessKeyId] = useState("");
  const [secretAccessKey, setSecretAccessKey] = useState("");
  const [sessionToken, setSessionToken] = useState("");
  const [friendlyName, setFriendlyName] = useState("Linux Desktop");

  const [probe, setProbe] = useState<ProbeResultDto | null>(null);
  const [passphrase, setPassphrase] = useState("");
  const [confirmPassphrase, setConfirmPassphrase] = useState("");
  const [rememberInKeyring, setRememberInKeyring] = useState(true);
  const [strength, setStrength] = useState<PassphraseStrengthDto | null>(null);

  const [initResult, setInitResult] = useState<InitVaultResultDto | null>(null);
  const [copied, setCopied] = useState(false);
  const [savedConfirmed, setSavedConfirmed] = useState(false);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!passphrase) {
      setStrength(null);
      return;
    }
    let cancelled = false;
    void ipc
      .evaluatePassphrase(passphrase)
      .then((res) => {
        if (!cancelled) setStrength(res);
      })
      .catch(() => {
        if (!cancelled) setStrength(null);
      });
    return () => {
      cancelled = true;
    };
  }, [passphrase]);

  const handleSelectPreset = (next: ProviderPreset) => {
    setPreset(next);
    setProbe(null);
    setError(null);
    const meta = PRESETS.find((p) => p.id === next);
    if (meta) {
      setRegion(meta.defaultRegion);
      setAddressingStyle(meta.defaultAddressing);
    }
  };

  const handleConnect = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const result = await ipc.probeAndConnect({
        preset,
        endpointUrl: endpointUrl.trim(),
        accountId: preset === "CloudflareR2" ? accountId.trim() || null : null,
        region: region.trim(),
        bucketName: bucketName.trim(),
        addressingStyle,
        accessKeyId: accessKeyId.trim(),
        secretAccessKey: secretAccessKey.trim(),
        sessionToken: sessionToken.trim() || null,
        friendlyName: friendlyName.trim() || "Linux Desktop",
      });
      setProbe(result);
      // Clear raw credentials from React state immediately after handing off to OS keyring.
      setAccessKeyId("");
      setSecretAccessKey("");
      setSessionToken("");
      if (!result.existingVaultDetected) {
        setStep("create");
      }
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const handleInitVault = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (passphrase.length < 8) {
      setError("Use a passphrase of at least 8 characters.");
      return;
    }
    if (passphrase !== confirmPassphrase) {
      setError("Passphrases do not match.");
      return;
    }
    setBusy(true);
    try {
      const result = await ipc.initVault(passphrase, rememberInKeyring);
      setPassphrase("");
      setConfirmPassphrase("");
      setInitResult(result);
      setStep("recovery");
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const handleCopyMnemonic = async () => {
    if (!initResult) return;
    try {
      await navigator.clipboard.writeText(
        initResult.recoveryMnemonicWords.join(" "),
      );
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      setError("Unable to access clipboard. Write down all 24 words manually.");
    }
  };

  return (
    <main className="centered-shell">
      <section className="auth-card">
        <div className="brand-header">
          <div className="brand-mark">
            <ShieldCheck size={22} />
          </div>
          <div>
            <h1 style={{ margin: 0, fontSize: "1.35rem" }}>CipherSilo</h1>
            <p className="muted" style={{ margin: 0, fontSize: "0.82rem" }}>
              Zero-knowledge encrypted cloud storage — compatible with Android
              v1.0.1
            </p>
          </div>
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

        {step === "connect" && (
          <form onSubmit={(e) => void handleConnect(e)}>
            <p className="muted" style={{ marginTop: 0, marginBottom: "1rem" }}>
              Connect your own S3-compatible bucket. Credentials stay exclusively
              in your OS keyring — zero CipherSilo servers or telemetry.
            </p>

            <div className="preset-grid">
              {PRESETS.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  className={`preset-card ${preset === item.id ? "active" : ""}`}
                  onClick={() => handleSelectPreset(item.id)}
                >
                  <strong>{item.name}</strong>
                  <span>{item.subtitle}</span>
                </button>
              ))}
            </div>

            <div className="form-grid">
              {preset === "CloudflareR2" && (
                <div className="field">
                  <label htmlFor="r2-account-id">Cloudflare Account ID</label>
                  <input
                    id="r2-account-id"
                    className="input mono"
                    value={accountId}
                    onChange={(e) => setAccountId(e.target.value)}
                    placeholder="32-char account ID"
                    required
                  />
                </div>
              )}

              {(preset === "BackblazeB2" || preset === "CustomS3") && (
                <div className="field">
                  <label htmlFor="s3-endpoint">Endpoint URL</label>
                  <input
                    id="s3-endpoint"
                    className="input mono"
                    value={endpointUrl}
                    onChange={(e) => setEndpointUrl(e.target.value)}
                    placeholder={
                      preset === "BackblazeB2"
                        ? "https://s3.us-west-004.backblazeb2.com"
                        : "http://127.0.0.1:9000"
                    }
                    required
                  />
                </div>
              )}

              <div className="field">
                <label htmlFor="s3-bucket">Bucket Name</label>
                <input
                  id="s3-bucket"
                  className="input mono"
                  value={bucketName}
                  onChange={(e) => setBucketName(e.target.value)}
                  placeholder="my-encrypted-vault"
                  required
                />
              </div>

              {preset !== "CloudflareR2" && (
                <div className="field">
                  <label htmlFor="s3-region">Region</label>
                  <input
                    id="s3-region"
                    className="input mono"
                    value={region}
                    onChange={(e) => setRegion(e.target.value)}
                    placeholder="us-east-1"
                    required={preset === "AwsS3"}
                  />
                </div>
              )}

              {(preset === "BackblazeB2" || preset === "CustomS3") && (
                <div className="field">
                  <label htmlFor="s3-addressing">Addressing Style</label>
                  <select
                    id="s3-addressing"
                    className="select"
                    value={addressingStyle}
                    onChange={(e) =>
                      setAddressingStyle(e.target.value as AddressingStyle)
                    }
                  >
                    <option value="PathStyle">Path-style</option>
                    <option value="VirtualHosted">Virtual-hosted</option>
                  </select>
                </div>
              )}

              <div className="field">
                <label htmlFor="s3-access-key">Access Key ID</label>
                <input
                  id="s3-access-key"
                  className="input mono"
                  value={accessKeyId}
                  onChange={(e) => setAccessKeyId(e.target.value)}
                  autoComplete="off"
                  required
                />
              </div>

              <div className="field">
                <label htmlFor="s3-secret-key">Secret Access Key</label>
                <input
                  id="s3-secret-key"
                  type="password"
                  className="input mono"
                  value={secretAccessKey}
                  onChange={(e) => setSecretAccessKey(e.target.value)}
                  autoComplete="off"
                  required
                />
              </div>

              <div className="field">
                <label htmlFor="s3-session-token">
                  Session Token (optional)
                </label>
                <input
                  id="s3-session-token"
                  type="password"
                  className="input mono"
                  value={sessionToken}
                  onChange={(e) => setSessionToken(e.target.value)}
                  autoComplete="off"
                />
              </div>

              <div className="field">
                <label htmlFor="device-name">Device Name</label>
                <input
                  id="device-name"
                  className="input"
                  value={friendlyName}
                  onChange={(e) => setFriendlyName(e.target.value)}
                  placeholder="Linux Workstation"
                />
              </div>
            </div>

            {probe?.existingVaultDetected && (
              <div
                className="banner banner-success"
                style={{ marginTop: "1rem", justifyContent: "space-between" }}
              >
                <div>
                  <strong>Existing vault detected</strong> in{" "}
                  <span className="mono">{probe.bucketName}</span> (format v
                  {probe.formatVersion ?? 1}). Unlock it with your passphrase or
                  24-word recovery key.
                </div>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={() => void onExistingVaultDetected()}
                >
                  <KeyRound size={14} />
                  Proceed to Unlock
                </button>
              </div>
            )}

            <div
              className="modal-footer"
              style={{ justifyContent: "space-between", marginTop: "1.35rem" }}
            >
              <div>
                {onBackToLocked && (
                  <button
                    type="button"
                    className="btn btn-ghost"
                    onClick={onBackToLocked}
                  >
                    Back to Unlock
                  </button>
                )}
              </div>
              <button type="submit" className="btn btn-primary" disabled={busy}>
                {busy && <Loader2 size={15} className="spin" />}
                Test &amp; Connect Bucket
              </button>
            </div>
          </form>
        )}

        {step === "create" && probe && (
          <form onSubmit={(e) => void handleInitVault(e)}>
            <div className="banner banner-info" style={{ marginBottom: "1rem" }}>
              <div>
                Bucket <strong className="mono">{probe.bucketName}</strong> is
                reachable and empty. Create a strong passphrase to initialize a
                new v1 zero-knowledge vault.
              </div>
            </div>

            <div className="section-stack" style={{ gap: "0.9rem" }}>
              <div className="field">
                <label htmlFor="new-pass">Vault Passphrase</label>
                <input
                  id="new-pass"
                  type="password"
                  className="input"
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                  placeholder="Enter a strong passphrase"
                  required
                />
                {strength && (
                  <div className="strength-meter">
                    <div className="strength-bars">
                      {[1, 2, 3, 4].map((idx) => (
                        <div
                          key={idx}
                          className={`strength-bar ${
                            idx <= strength.score
                              ? `filled-${strength.level}`
                              : ""
                          }`}
                        />
                      ))}
                    </div>
                    <span className="muted" style={{ fontSize: "0.75rem" }}>
                      Strength: <strong>{strength.label}</strong>
                    </span>
                  </div>
                )}
              </div>

              <div className="field">
                <label htmlFor="confirm-pass">Confirm Passphrase</label>
                <input
                  id="confirm-pass"
                  type="password"
                  className="input"
                  value={confirmPassphrase}
                  onChange={(e) => setConfirmPassphrase(e.target.value)}
                  placeholder="Re-enter passphrase"
                  required
                />
              </div>

              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={rememberInKeyring}
                  onChange={(e) => setRememberInKeyring(e.target.checked)}
                />
                <span>Remember unlocked vault key in OS keyring</span>
              </label>
            </div>

            <div className="modal-footer" style={{ justifyContent: "space-between" }}>
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => setStep("connect")}
                disabled={busy}
              >
                Back
              </button>
              <button type="submit" className="btn btn-primary" disabled={busy}>
                {busy && <Loader2 size={15} className="spin" />}
                Create Encrypted Vault
              </button>
            </div>
          </form>
        )}

        {step === "recovery" && initResult && (
          <div>
            <div className="banner banner-warning">
              <AlertTriangle size={16} style={{ flexShrink: 0, marginTop: 2 }} />
              <div>
                <strong>Save your 24-word recovery key now.</strong> This is the
                only way to unlock your vault if you forget your passphrase. It
                will not be shown again.
              </div>
            </div>

            <div className="mnemonic-grid">
              {initResult.recoveryMnemonicWords.map((word, index) => (
                <div key={`${index}-${word}`} className="mnemonic-word">
                  <span className="idx tabular">{index + 1}.</span>
                  <span className="mono">{word}</span>
                </div>
              ))}
            </div>

            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                gap: "0.75rem",
                flexWrap: "wrap",
              }}
            >
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => void handleCopyMnemonic()}
              >
                {copied ? <Check size={14} /> : <Copy size={14} />}
                {copied ? "Copied" : "Copy 24 Words"}
              </button>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={savedConfirmed}
                  onChange={(e) => setSavedConfirmed(e.target.checked)}
                />
                <span>I saved my 24-word recovery key</span>
              </label>
            </div>

            <div className="modal-footer">
              <button
                type="button"
                className="btn btn-primary"
                disabled={!savedConfirmed}
                onClick={() => void onVaultInitialized()}
              >
                Open My Vault
              </button>
            </div>
          </div>
        )}
      </section>
    </main>
  );
}
