// One phone number field for the whole app (UX2): a searchable country
// dropdown (flag, name, +dial code) plus the national digits. Emits E.164
// when the number is valid for the chosen country; pasting "+<cc>…" or
// "00<cc>…" switches the country.
import { useEffect, useMemo, useRef, useState } from "react";
import type { CountryCode } from "libphonenumber-js";
import { COUNTRIES, countryByIso, defaultCountry, normalizePhone, splitE164 } from "../core/phone.js";
import { loadState } from "../core/state.js";

/** Default country: the user's own number, else the browser locale, else US. */
export function uiDefaultCountry(): CountryCode {
  let own: string | undefined;
  try {
    const h = loadState().handle;
    own = h && h.startsWith("+") ? h : undefined;
  } catch {
    own = undefined;
  }
  return defaultCountry(own, typeof navigator !== "undefined" ? navigator.languages ?? [navigator.language] : []);
}

export interface PhoneValue {
  e164?: string; // set only when valid
  raw: string; // national digits as typed
  country: CountryCode;
}

export function PhoneInput({
  id,
  label,
  value,
  onChange,
  testId = "phone",
  autoFocus,
  initialCountry,
}: {
  id: string;
  label?: string;
  /** Initial E.164 value (e.g. when editing). */
  value?: string;
  onChange: (v: PhoneValue) => void;
  testId?: string;
  autoFocus?: boolean;
  initialCountry?: CountryCode;
}) {
  const init = useMemo(() => splitE164(value), [value]);
  const [country, setCountry] = useState<CountryCode>(init.country ?? initialCountry ?? uiDefaultCountry());
  const [digits, setDigits] = useState(init.national);
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  const [touched, setTouched] = useState(false);
  const search = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const s = splitE164(value);
    if (value && s.national) {
      if (s.country) setCountry(s.country);
      setDigits(s.national);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [value]);

  const n = digits ? normalizePhone(digits, country) : { valid: false as const, e164: undefined };
  const emit = (c: CountryCode, d: string) => {
    const r = d ? normalizePhone(d, c) : { valid: false, e164: undefined };
    onChange({ e164: r.valid ? r.e164 : undefined, raw: d, country: c });
  };

  const onDigits = (text: string) => {
    const t = text.trim();
    if (/^(\+|00)/.test(t.replace(/^[\s(]+/, ""))) {
      // A full international number was pasted or typed: switch the country.
      const r = normalizePhone(t, country);
      const s = splitE164(r.e164);
      if (r.e164 && s.country && s.national) {
        setCountry(s.country);
        setDigits(s.national);
        setTouched(true);
        emit(s.country, s.national);
        return;
      }
    }
    const d = t.replace(/[\s\u00a0().\-\/]/g, "").replace(/[^0-9+]/g, "");
    setDigits(d);
    emit(country, d);
  };

  const onBlur = () => {
    setTouched(true);
    // Drop a national trunk prefix (UK/IL/DE "0…") once the number parses.
    const s = n.e164 ? splitE164(n.e164) : undefined;
    if (s?.national && s.country === country && s.national !== digits) {
      setDigits(s.national);
      emit(country, s.national);
    }
  };

  const pick = (c: CountryCode) => {
    setCountry(c);
    setOpen(false);
    setQ("");
    emit(c, digits);
  };

  const cur = countryByIso(country);
  const ql = q.trim().toLowerCase().replace(/^\+/, "");
  const list = ql
    ? COUNTRIES.filter((c) => c.name.toLowerCase().includes(ql) || c.iso.toLowerCase() === ql || c.dial.startsWith(ql))
    : COUNTRIES;
  const showErr = digits.length > 0 && !n.valid && (touched || digits.length >= 6);

  return (
    <div className="phone-input" data-testid={`${testId}-field`} data-e164={n.valid ? n.e164 : ""}>
      {label && <label className="field" htmlFor={id}>{label}</label>}
      <div className="phone-row">
        <button
          type="button"
          className="input country-btn"
          aria-haspopup="listbox"
          aria-expanded={open}
          aria-label={`Country: ${cur?.name ?? country} +${cur?.dial ?? ""}`}
          data-testid={`${testId}-country`}
          data-country={country}
          onClick={() => {
            setOpen(!open);
            setTimeout(() => search.current?.focus(), 0);
          }}
        >
          <span aria-hidden>{cur?.flag}</span> +{cur?.dial}
        </button>
        <input
          id={id}
          className="input"
          data-testid={testId}
          type="tel"
          inputMode="tel"
          autoComplete="tel-national"
          placeholder="National number"
          autoFocus={autoFocus}
          value={digits}
          aria-invalid={showErr}
          onChange={(e) => onDigits(e.target.value)}
          onBlur={onBlur}
        />
      </div>
      {open && (
        <div className="country-pop" role="dialog" aria-label="Choose a country">
          <input
            ref={search}
            className="input"
            placeholder="Search country or code"
            data-testid={`${testId}-country-search`}
            value={q}
            onChange={(e) => setQ(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape") (e.stopPropagation(), setOpen(false));
              if (e.key === "Enter") (e.preventDefault(), list[0] && pick(list[0].iso));
            }}
          />
          <ul role="listbox" className="country-list">
            {list.map((c) => (
              <li key={c.iso} role="option" aria-selected={c.iso === country}>
                <button type="button" data-testid={`country-option-${c.iso}`} onClick={() => pick(c.iso)}>
                  <span aria-hidden>{c.flag}</span> <span className="cname">{c.name}</span> <span className="muted">+{c.dial}</span>
                </button>
              </li>
            ))}
            {list.length === 0 && <li className="muted small">No country matches</li>}
          </ul>
        </div>
      )}
      {showErr && (
        <span className="xs phone-err" role="alert" data-testid={`${testId}-invalid`}>
          Not a valid number for {cur?.name ?? country}
        </span>
      )}
    </div>
  );
}
