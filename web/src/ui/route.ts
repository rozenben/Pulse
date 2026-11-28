// Hash routes: #/chats, #/chats/<conversation>, #/contacts, #/settings, #/outbox.
export type Route = { name: string; conversation?: string };

export const TABS = [
  { name: "chats", label: "Chats", icon: "chat", testid: "nav-chat" },
  { name: "contacts", label: "Contacts", icon: "contacts", testid: "nav-contacts" },
  { name: "settings", label: "Settings", icon: "settings", testid: "nav-settings" },
] as const;

export function parseRoute(hash: string): Route {
  const parts = hash.replace(/^#\/?/, "").split("/").filter(Boolean);
  if (parts.length === 0) return { name: "default" };
  if (parts[0] === "chat") return { name: "chats" }; // legacy link
  if (parts[0] === "friends") return { name: "contacts" }; // pre-Revision-3 link
  if (parts[0] === "chats" && parts[1]) return { name: "chats", conversation: decodeURIComponent(parts[1]) };
  return { name: parts[0] };
}
