import { useQuery } from "@tanstack/react-query"
import { get, type Me } from "@/lib/api"

// What a role may do is decided on the server, route by route (ADR-0033). What is here
// only spares a technician the pages and switches that would refuse them.

export const ROLES: Record<string, string> = { admin: "Admin", techniker: "Techniker" }

const ADMIN_PAGES = ["/keys", "/webhooks", "/tokens", "/users", "/settings"]

/** Whether a page of the app, given by its path, is one for admins. */
export const needsAdmin = (path: string) => ADMIN_PAGES.includes(path.split(/[?#]/)[0])

export const isAdmin = (me?: Me) => me?.role === "admin"

/** Whether whoever is signed in is an admin. */
export function useAdmin(): boolean {
  return isAdmin(useQuery({ queryKey: ["me"], queryFn: () => get<Me>("/api/me") }).data)
}
