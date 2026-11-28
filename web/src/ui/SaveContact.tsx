// "Save contact" in a chat header: saves the 1:1 peer to this account's
// private Contacts (POST /v1/contacts/from-conversation). Never notifies them.
import { useEffect, useState } from "react";
import { cachedContacts, contactEvents, listContacts, saveFromConversation } from "../core/contacts.js";
import { Button, friendlyError } from "./components.js";
import { Icon } from "./icons.js";

export function SaveContactButton({ conversationId, peerId }: { conversationId: string; peerId: string }) {
  const isSaved = () => !!cachedContacts()?.some((c) => c.linked_user_id === peerId);
  const [saved, setSaved] = useState(isSaved);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string>();
  useEffect(() => {
    let live = true;
    const f = () => live && setSaved(isSaved());
    void listContacts().then(f, () => undefined);
    contactEvents.addEventListener("change", f);
    return () => {
      live = false;
      contactEvents.removeEventListener("change", f);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [peerId]);
  if (saved) {
    return (
      <span className="badge success save-contact" data-testid="contact-saved">
        <Icon name="check" size={12} /> In contacts
      </span>
    );
  }
  return (
    <Button
      size="sm"
      variant="secondary"
      className="save-contact"
      data-testid="save-contact"
      title={err}
      disabled={busy}
      onClick={async () => {
        setBusy(true);
        try {
          await saveFromConversation(conversationId);
          await listContacts();
          setSaved(true);
        } catch (e) {
          setErr(friendlyError(e));
        } finally {
          setBusy(false);
        }
      }}
    >
      <Icon name="user-plus" size={16} /> Save contact
    </Button>
  );
}
