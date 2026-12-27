import { useRef, useState, type InputHTMLAttributes } from "react";
import { Eye, EyeOff } from "lucide-react";

export interface PasswordInputProps
  extends Omit<InputHTMLAttributes<HTMLInputElement>, "type"> {
  toggleLabel?: string;
}

export function PasswordInput({
  className = "input",
  toggleLabel = "passphrase",
  ...rest
}: PasswordInputProps) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [visible, setVisible] = useState(false);

  const handleToggle = () => {
    const el = inputRef.current;
    const start = el?.selectionStart ?? null;
    const end = el?.selectionEnd ?? null;
    setVisible((prev) => !prev);
    requestAnimationFrame(() => {
      const next = inputRef.current;
      if (!next) return;
      next.focus({ preventScroll: true });
      if (start !== null && end !== null) {
        try {
          next.setSelectionRange(start, end);
        } catch {
          // Ignore selection errors if the input does not support selection ranges.
        }
      }
    });
  };

  const actionLabel = visible ? `Hide ${toggleLabel}` : `Show ${toggleLabel}`;

  return (
    <div className="password-field">
      <input
        {...rest}
        ref={inputRef}
        type={visible ? "text" : "password"}
        className={`${className} password-input`.trim()}
      />
      <button
        type="button"
        className="password-toggle-btn"
        onClick={handleToggle}
        aria-label={actionLabel}
        aria-pressed={visible}
        title={actionLabel}
      >
        {visible ? <EyeOff size={16} /> : <Eye size={16} />}
      </button>
    </div>
  );
}
