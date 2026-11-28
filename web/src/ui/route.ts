// Hash routes: #/chats, #/chats/<conversation>, #/feed, #/friends, #/settings, #/outbox.
export type Route = { name: string; conversation?: string };

export const TABS = [
  { name: "chats", label: "Chats", icon: "chat", testid: "nav-chat" },
  { name: "feed", label: "Feed", icon: "feed", testid: "nav-feed" },
  { name: "friends", label: "Friends", icon: "friends", testid: "nav-friends" },
  { name: "settings", label: "Settings", icon: "settings", testid: "nav-settings" },
] as const;

export function parseRoute(hash: string): Route {
  const parts = hash.replace(/^#\/?/, "").split("/").filter(Boolean);
  if (parts.length === 0) return { name: "default" };
  if (parts[0] === "chat") return { name: "chats" }; // legacy link
  if (parts[0] === "chats" && parts[1]) return { name: "chats", conversation: decodeURIComponent(parts[1]) };
  return { name: parts[0] };
}
