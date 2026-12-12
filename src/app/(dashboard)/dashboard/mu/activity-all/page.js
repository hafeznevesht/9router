"use client";
// Admin: everyone's activity.
import { useEffect, useState } from "react";
import { Card } from "@/shared/components";
import ActivityTable from "@/multiuser/ui/ActivityTable";
import { api } from "@/multiuser/ui/useMultiUser";

export default function AllActivityPage() {
  const [users, setUsers] = useState([]);
  useEffect(() => { api("GET", "/api/mu/admin/users").then((d) => setUsers(d.users)).catch(() => {}); }, []);
  return (
    <div className="flex flex-col gap-4">
      <Card title="Activity log" subtitle="Sign-ins, security events, admin actions, every change made through the dashboard and every /v1 request — for all users.">
        <ActivityTable endpoint="/api/mu/admin/activity" users={users} showUser />
      </Card>
    </div>
  );
}
