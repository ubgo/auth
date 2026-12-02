// The organization plugin from a browser, beyond the first tour in flows.ts:
// the invitations page, members and roles, a permission check for the UI,
// and teams. Type-checked by task ts:check; the "From TypeScript" section of
// docs/plugins/organization.md shows these blocks.

import { createAuthClient, organization, ORGANIZATION_SLUG_PATTERN, safeReturnPath } from "../src/index.ts";

const auth = createAuthClient({ baseURL: "/auth", plugins: [organization()] });

// The page the invitation mail links to: the invitations addressed to the
// user's verified addresses, each accepted by id. An unverified address sees
// none (the invitation is for whoever proved the address).
// ds:def id=tsp-org-invitations-5kq2wx8m owner=@khanakia stability=stable
export async function acceptAllInvitations(): Promise<string[]> {
  const { data } = await auth.organization.invites();
  const joined: string[] = [];
  for (const invitation of data?.invites ?? []) {
    const { data: org, error } = await auth.organization.accept({ inviteId: invitation.id });
    if (!error) joined.push(`${org.name} as ${invitation.role}`);
  }
  return joined;
}

// Members and their roles, and a role change. A role no higher than the
// caller's; the last owner cannot be demoted (organization.last_owner).
// ds:def id=tsp-org-members-8mw3qk2x owner=@khanakia stability=stable
export async function promote(orgId: string, userId: string): Promise<string> {
  const { data } = await auth.organization.members({ orgId, limit: "100" });
  if (!(data?.members ?? []).some((m) => m.user.id === userId)) return "Not a member.";
  const { error } = await auth.organization.setRole({ orgId, userId, role: "admin" });
  if (!error) return "Promoted.";
  return error.code === "organization.forbidden" ? "Only an owner or admin can change roles." : error.message;
}

// Hide a button the caller could not use. The server checks again on the
// real call; this is for the UI only.
// ds:def id=tsp-org-permission-3nx7wk9q owner=@khanakia stability=stable
export async function canInvite(orgId: string): Promise<boolean> {
  const { data } = await auth.organization.hasPermission({ orgId, permissions: { invitation: ["create"] } });
  return data?.success ?? false;
}

// Switch the active organization (orgId or orgSlug; neither clears it),
// then read it back. The active organization is kept on the session.
// ds:def id=tsp-org-active-6qk2mw4n owner=@khanakia stability=stable
export async function switchTo(slug: string): Promise<string | null> {
  const switched = await auth.organization.setActive({ orgSlug: slug });
  if (switched.error) return null; // organization.not_member
  const { data } = await auth.organization.active();
  return data?.organization?.name ?? null;
}

// Teams (organization.Teams()): create one and add a member to it.
// ds:def id=tsp-org-teams-9wq4kx7m owner=@khanakia stability=stable
export async function teamWith(orgId: string, name: string, userId: string): Promise<string | null> {
  const team = await auth.organization.createTeam({ orgId, name });
  if (team.error) return null;
  const added = await auth.organization.addTeamMember({ teamId: team.data.id, userId });
  return added.error ? null : team.data.id;
}

// A Members page under organization.MemberActions(): each row says what the
// caller may do, so the page offers a role menu and a remove button only
// where the server will allow them, and says why a row is locked. The rules
// stay on the server; nothing here decides.
// ds:def id=tsp-org-actions-7q3wk5xn owner=@khanakia stability=stable
export async function memberRows(orgId: string): Promise<string[]> {
  const { data } = await auth.organization.members({ orgId });
  return (data?.members ?? []).map((m) => {
    const can = m.actions;
    if (!can) return `${m.email ?? m.user.name}: ${m.role}`; // the option is off
    const offers = [...(can.roleChoices ?? []).map((r) => `make ${r}`), ...(can.removable ? ["remove"] : [])];
    const locked = can.locked === "organization.owners_only" ? "only an owner manages an owner" : can.locked === "organization.last_owner" ? "the last owner stays" : "";
    return `${m.email ?? m.user.name}: ${m.role} (${offers.join(", ") || locked || "nothing to do"})`;
  });
}

// Add a person by address (organization.AddByAddress()), with the refusals
// of organization.PreciseRefusals() worded for the form. No mail is sent and
// nothing is confirmed: the address typed is the address let in.
// ds:def id=tsp-org-addmember-4n8xq2wm owner=@khanakia stability=stable
export async function addByAddress(orgId: string, email: string): Promise<string> {
  const { data, error } = await auth.organization.addMember({ orgId, email, role: "member" });
  if (!error) return data.created ? `${data.member.email} can now sign in.` : `${data.member.email} was added.`;
  switch (error.code) {
    case "organization.already_member":
      return "This person is already a member.";
    case "organization.members_role":
      return "Only owners and admins add members.";
    case "organization.owners_only":
      return "Only an owner adds an owner.";
    case "auth.identifier_invalid":
      return "Enter an email address such as name@example.com.";
    default:
      return error.message;
  }
}

// A create form that checks the slug before it asks the server, with the
// plugin's own pattern, and a sign-in page that follows only a path of this
// site after signing in.
// ds:def id=tsp-org-slug-returnpath-9k2wm6qx owner=@khanakia stability=stable
export function slugProblem(slug: string): string | null {
  return ORGANIZATION_SLUG_PATTERN.test(slug) ? null : "Use 2 to 48 lowercase letters, digits and dashes, not starting with a dash.";
}

export function afterSignIn(search: string): string {
  // "?redirect=/settings" lands on /settings; "?redirect=//evil.example" on "/".
  return safeReturnPath(new URLSearchParams(search).get("redirect"));
}

// What the add or invite form offers, from the members result itself
// (organization.MemberActions()): the roles the caller may give a new
// person, by address and by invitation. An empty list means no form at all.
// ds:def id=tsp-org-caller-5w9kq3xm owner=@khanakia stability=stable
export async function newMemberRoles(orgId: string): Promise<{ add: string[]; invite: string[] }> {
  const { data } = await auth.organization.members({ orgId, limit: "1" });
  return { add: data?.caller?.addRoles ?? [], invite: data?.caller?.inviteRoles ?? [] };
}
