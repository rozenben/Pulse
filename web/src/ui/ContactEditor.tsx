// Add / edit a contact. Numbers are normalised to E.164 on this device and
// re-validated by the server (§10.5a). Saving never needs a biometric prompt.
import { useEffect, useState } from "react";
import { Contact, addContact, deleteContact, editContact } from "../core/contacts.js";
import { PhoneInput, uiDefaultCountry } from "./PhoneInput.js";
import { Button, Sheet, friendlyError } from "./components.js";
import { Icon } from "./icons.js";

export const COUNTRY_KEY = "pulse.contacts.country";
/** Default country for numbers typed without +: the user's own number, else the browser locale, else US. */
export const defaultCountry = (): string => uiDefaultCountry();

export function ContactEditor({
  open,
  onClose,
  contact,
  initial,
}: {
  open: boolean;
  onClose: (saved?: Contact) => void;
  contact?: Contact;
  initial?: { display_name?: string; phone?: string; username?: string };
}) {
  const [name, setName] = useState("");
  const [phone, setPhone] = useState(""); // initial E.164 shown in the field
  const [phoneOut, setPhoneOut] = useState<{ e164?: string; raw: string }>({ raw: "" });
  const [username, setUsername] = useState("");
  const [note, setNote] = useState("");
  const [err, setErr] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);

  useEffect(() => {
    if (!open) return;
    setName(contact?.display_name ?? initial?.display_name ?? "");
    const p0 = contact?.phone_e164 ?? initial?.phone ?? "";
    setPhone(p0);
    setPhoneOut({ e164: p0 || undefined, raw: p0 });
    setUsername(contact?.username ? "@" + contact.username : initial?.username ? "@" + initial.username : "");
    setNote(contact?.note ?? "");
    setErr(undefined);
    setConfirmDelete(false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, contact]);

  const save = async () => {
    setErr(undefined);
    const p = phoneOut.raw.trim() ? phoneOut.e164 : undefined;
    if (phoneOut.raw.trim() && !p) return setErr("That phone number doesn't look right for the chosen country.");
    const u = username.trim().replace(/^@/, "").toLowerCase();
    if (u && !/^[a-z0-9_.]{3,32}$/.test(u)) return setErr("Usernames are 3–32 letters, digits, _ or .");
    if (!p && !u) return setErr("Add a phone number or a @username.");
    if (!name.trim()) return setErr("Add a name.");
    setBusy(true);
    try {
      const f = { display_name: name.trim(), phone_e164: p ?? null, username: u || null, note: note.trim() || null };
      const saved = contact ? await editContact(contact, f) : await addContact(f);
      onClose(saved);
    } catch (e) {
      const code = (e as { code?: string })?.code;
      setErr(
        code === "CONTACT_EXISTS"
          ? "You already have a contact with that number or username."
          : code === "CONTACT_CONFLICT"
            ? "This contact changed on another device. Close and try again."
            : friendlyError(e),
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <Sheet open={open} onClose={() => onClose()} title={contact ? "Edit contact" : "New contact"}>
      <form
        className="stack"
        data-testid="contact-editor"
        onSubmit={(e) => {
          e.preventDefault();
          void save();
        }}
      >
        <label className="field">
          <span className="small">Name</span>
          <input data-testid="contact-name" value={name} maxLength={100} autoFocus onChange={(e) => setName(e.target.value)} />
        </label>
        {open && (
          <PhoneInput key={(contact?.contact_id ?? "new") + phone} id="contact-phone-input" label="Phone number" testId="contact-phone" value={phone || undefined}
            onChange={(v) => setPhoneOut({ e164: v.e164, raw: v.raw })} />
        )}
        <label className="field">
          <span className="small">Username (optional)</span>
          <input data-testid="contact-username" placeholder="@username" autoCapitalize="none" value={username} onChange={(e) => setUsername(e.target.value)} />
        </label>
        <label className="field">
          <span className="small">Note (optional)</span>
          <input data-testid="contact-note" maxLength={500} value={note} onChange={(e) => setNote(e.target.value)} />
        </label>
        {err && <p role="alert" className="notice error" data-testid="contact-error">{err}</p>}
        <Button block data-testid="contact-save" disabled={busy}>
          <Icon name="check" /> Save
        </Button>
        {contact &&
          (confirmDelete ? (
            <Button
              type="button"
              block
              variant="secondary"
              data-testid="contact-delete-confirm"
              disabled={busy}
              onClick={async () => {
                setBusy(true);
                try {
                  await deleteContact(contact);
                  onClose();
                } catch (e) {
                  setErr(friendlyError(e));
                } finally {
                  setBusy(false);
                }
              }}
            >
              <Icon name="trash" /> Delete {contact.display_name}? Tap to confirm
            </Button>
          ) : (
            <Button type="button" block variant="ghost" data-testid="contact-delete" onClick={() => setConfirmDelete(true)}>
              <Icon name="trash" /> Delete contact
            </Button>
          ))}
        <p className="xs muted">Contacts are private to you. Saving someone doesn't notify them.</p>
      </form>
    </Sheet>
  );
}
