// Import contacts from the phone (Contact Picker API, Android Chrome) or a
// .vcf / .csv file. Files are parsed here; only the previewed, normalised
// entries are sent to the server (§11.6a).
import { useState } from "react";
import { ImportResult, importContacts } from "../core/contacts.js";
import { COUNTRIES, Preview, RawEntry, buildPreview, fromPicker, parseCsv, parseVcf } from "../core/contactsParse.js";
import { Button, Sheet, friendlyError } from "./components.js";
import { Icon } from "./icons.js";
import { COUNTRY_KEY, defaultCountry } from "./ContactEditor.js";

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
  const preview: Preview | undefined = raw ? buildPreview(raw.entries, country) : undefined;

  const reset = () => {
    setRaw(undefined);
    setResult(undefined);
    setErr(undefined);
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
              localStorage.setItem(COUNTRY_KEY, e.target.value);
            }}
          >
            {COUNTRIES.map((c) => (
              <option key={c.iso} value={c.iso}>{c.name}</option>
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
              {preview.invalid.length > 0 && <> · {preview.invalid.length} number{preview.invalid.length === 1 ? "" : "s"} skipped</>}
            </p>
            <ul className="import-list">
              {preview.contacts.slice(0, 200).map((c) => (
                <li key={(c.phone_e164 ?? "") + (c.username ?? "")} data-testid="import-row" className="small">
                  <span>{c.display_name}</span> <span className="muted">{c.phone_e164 ?? "@" + c.username}</span>
                </li>
              ))}
            </ul>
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
