// Import contacts from the phone (Contact Picker API, Android Chrome) or a
// .vcf / .csv file. Files are parsed here; only the previewed, normalised
// entries are sent to the server (§11.6a).
import { atHandle } from "./people.js";
import { useState } from "react";
import { ImportResult, importContacts } from "../core/contacts.js";
import { COUNTRIES, Preview, RawEntry, buildPreview, fromPicker, parseCsv, parseVcf, toE164 } from "../core/contactsParse.js";
import { Button, Sheet, friendlyError } from "./components.js";
import { Icon } from "./icons.js";
import { defaultCountry } from "./ContactEditor.js";

type Source = "PICKER" | "VCF" | "CSV";
const MAX_FILE = 5 * 1024 * 1024;

interface PickerNav {
  contacts?: { select(props: string[], opts: { multiple: boolean }): Promise<{ name?: string[]; tel?: string[] }[]> };
}

export const pickerSupported = () => typeof navigator !== "undefined" && !!(navigator as unknown as PickerNav).contacts?.select;

export function ImportContacts({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [country, setCountry] = useState(defaultCountry);
  const [raw, setRaw] = useState<{ source: Source; entries: RawEntry[]; label: string }>();
  const [result, setResult] = useState<ImportResult>();
  const [err, setErr] = useState<string>();
  const [busy, setBusy] = useState(false);
  // Inline fixes for numbers that did not parse, keyed "entry:phone".
  const [fixes, setFixes] = useState<Record<string, string>>({});
  const entries: RawEntry[] | undefined = raw?.entries.map((e, i) => ({ ...e, phones: e.phones.map((p, j) => fixes[`${i}:${j}`] ?? p) }));
  const preview: Preview | undefined = entries ? buildPreview(entries, country) : undefined;
  // Invalid numbers (shown, excluded unless fixed inline).
  const invalid = (raw?.entries ?? []).flatMap((e, i) =>
    e.phones.map((p, j) => ({ key: `${i}:${j}`, name: e.name, original: p, value: fixes[`${i}:${j}`] ?? p }))
      .filter((x) => !toE164(x.value, country)),
  );

  const reset = () => {
    setRaw(undefined);
    setResult(undefined);
    setErr(undefined);
    setFixes({});
  };
  const close = () => {
    reset();
    onClose();
  };

  const onFile = async (f: File | undefined) => {
    reset();
    if (!f) return;
    if (f.size > MAX_FILE) return setErr("That file is too large (5 MB maximum).");
    const text = await f.text();
    const isVcf = /\.vcf$/i.test(f.name) || /BEGIN:VCARD/i.test(text.slice(0, 2000));
    const entries = isVcf ? parseVcf(text) : parseCsv(text);
    if (entries.length === 0) return setErr("No contacts found in that file. Use a .vcf (vCard) or a .csv with name and phone columns.");
    setRaw({ source: isVcf ? "VCF" : "CSV", entries, label: f.name });
  };

  const pick = async () => {
    reset();
    try {
      const sel = await (navigator as unknown as PickerNav).contacts!.select(["name", "tel"], { multiple: true });
      if (sel.length) setRaw({ source: "PICKER", entries: fromPicker(sel), label: "your phone" });
    } catch (e) {
      setErr(friendlyError(e));
    }
  };

  const doImport = async () => {
    if (!raw || !preview) return;
    setBusy(true);
    setErr(undefined);
    try {
      setResult(await importContacts(raw.source, preview.contacts));
      setRaw(undefined);
    } catch (e) {
      setErr(friendlyError(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Sheet open={open} onClose={close} title="Import contacts">
      <div className="stack" data-testid="import-sheet">
        <label className="field">
          <span className="small">Numbers without a country code are from</span>
          <select
            data-testid="import-country"
            value={country}
            onChange={(e) => {
              setCountry(e.target.value);
            }}
          >
            {COUNTRIES.map((c) => (
              <option key={c.iso} value={c.iso}>{c.flag} {c.name} (+{c.dial})</option>
            ))}
          </select>
        </label>
        {!raw && !result && (
          <>
            {pickerSupported() && (
              <Button block data-testid="import-picker" onClick={pick}>
                <Icon name="contacts" /> Import from phone
              </Button>
            )}
            <label className="btn secondary block file-btn" data-testid="import-file-label">
              <Icon name="upload" /> Import file (.vcf or .csv)
              <input
                type="file"
                data-testid="import-file"
                accept=".vcf,.csv,text/vcard,text/x-vcard,text/csv"
                className="sr-only"
                onChange={(e) => void onFile(e.target.files?.[0])}
              />
            </label>
            <p className="xs muted">
              The file is read on this device. Only names, numbers, usernames and notes you import are saved to your private contacts.
            </p>
          </>
        )}
        {raw && preview && (
          <div data-testid="import-preview" className="stack">
            <p className="small">
              <strong data-testid="import-count">{preview.contacts.length}</strong> contact{preview.contacts.length === 1 ? "" : "s"} from {raw.label}
              {preview.merged > 0 && <> · {preview.merged} duplicate{preview.merged === 1 ? "" : "s"} merged</>}
              {invalid.length > 0 && <> · <span data-testid="import-invalid-count">{invalid.length}</span> invalid number{invalid.length === 1 ? "" : "s"} excluded</>}
            </p>
            <ul className="import-list">
              {preview.contacts.slice(0, 200).map((c) => (
                <li key={(c.phone_e164 ?? "") + (c.username ?? "")} data-testid="import-row" className="small">
                  <span>{c.display_name}</span> <span className="muted" data-testid="import-row-phone">{c.phone_e164 ?? atHandle(c.username ?? "")}</span>
                </li>
              ))}
            </ul>
            {invalid.length > 0 && (
              <div className="stack" data-testid="import-invalid">
                <p className="small"><strong>Not valid numbers</strong>. These are not imported unless you fix them:</p>
                <ul className="import-list">
                  {invalid.slice(0, 100).map((x) => (
                    <li key={x.key} data-testid="import-invalid-row" className="small">
                      <span>{x.name || "(no name)"}</span>{" "}
                      <input
                        className="input"
                        data-testid="import-fix"
                        aria-label={`Fix number for ${x.name || "contact"}`}
                        inputMode="tel"
                        value={x.value}
                        onChange={(e) => setFixes({ ...fixes, [x.key]: e.target.value })}
                      />
                    </li>
                  ))}
                </ul>
              </div>
            )}
            <Button block data-testid="import-confirm" disabled={busy || preview.contacts.length === 0} onClick={doImport}>
              Import {preview.contacts.length}
            </Button>
            <Button block variant="ghost" onClick={reset}>Choose another</Button>
          </div>
        )}
        {result && (
          <div className="notice info" role="status" data-testid="import-result">
            <p>
              {result.created} added, {result.updated} updated{result.skipped ? `, ${result.skipped} already saved or skipped` : ""}.
            </p>
            <p data-testid="import-on-pulse">
              <strong>{result.onPulse}</strong> {result.onPulse === 1 ? "is" : "are"} on Pulse.
            </p>
            {result.discoveryError && <p className="xs">Couldn't check who is on Pulse right now ({result.discoveryError}).</p>}
            <Button block data-testid="import-done" onClick={close}>Done</Button>
          </div>
        )}
        {err && <p role="alert" className="notice error" data-testid="import-error">{err}</p>}
      </div>
    </Sheet>
  );
}
