"use client";

import { useEffect, useState } from "react";

import { auth, type CurrentUser } from "@/lib/auth";

const FALLBACK: CurrentUser = {
  id: "1",
  name: "Apollo ARTEX",
  username: "apollo-artex",
  email: "Console Admin",
  avatar: "",
  role: "operator",
};

function formatDisplayUser(u: CurrentUser): CurrentUser {
  const isDefaultName = !u.name || u.name.trim().toUpperCase() === "ARTEX";
  return {
    ...u,
    name: isDefaultName ? "Apollo ARTEX" : u.name,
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
