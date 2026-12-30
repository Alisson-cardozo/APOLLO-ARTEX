"use client";

import { useEffect, useState } from "react";

import { auth, type CurrentUser } from "@/lib/auth";

const FALLBACK: CurrentUser = {
  id: "1",
  name: "Olho de Zeus",
  username: "olho-de-zeus",
  email: "Console Admin",
  avatar: "",
  role: "operator",
};

function formatDisplayUser(u: CurrentUser): CurrentUser {
  const normalized = u.name?.trim().toUpperCase() ?? "";
  const isDefaultName = !normalized || normalized === "ARTEX" || normalized === "APOLLO ARTEX";
  return {
    ...u,
    name: isDefaultName ? "Olho de Zeus" : u.name,
    email: u.email || "Console Admin",
  };
}

export function useCurrentUser(): CurrentUser {
  const [user, setUser] = useState<CurrentUser>(FALLBACK);

  useEffect(() => {
    const u = auth.getCurrentUser();
    if (u) setUser(formatDisplayUser(u));
  }, []);

  return user;
}
