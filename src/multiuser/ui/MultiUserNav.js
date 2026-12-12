"use client";
// Sidebar block: who is signed in + account/admin pages.
import Link from "next/link";
import { usePathname } from "next/navigation";
import { cn } from "@/shared/utils/cn";
import { useMe } from "./useMultiUser";

export default function MultiUserNav({ onClose }) {
  const me = useMe();
  const pathname = usePathname();
  if (!me) return null;
  const items = [
    { href: "/dashboard/mu/account", label: "My account & 2FA", icon: "shield_person" },
    ...(me.role === "admin"
      ? [
          { href: "/dashboard/mu/users", label: "Users", icon: "group" },
          { href: "/dashboard/mu/activity-all", label: "Activity log", icon: "history" },
        ]
      : [{ href: "/dashboard/mu/account#activity", label: "My activity", icon: "history" }]),
  ];
  return (
    <div className="mb-2 pb-2 border-b border-border/50">
      <div className="px-3 pb-1 flex items-center gap-2 text-[11px] text-text-muted">
        <span className="material-symbols-outlined text-[14px]">person</span>
        <span className="truncate font-medium text-text-main">{me.username}</span>
        <span className={cn("ml-auto px-1.5 py-0.5 rounded text-[10px] font-semibold", me.role === "admin" ? "bg-brand-500/15 text-brand-700 dark:text-brand-300" : "bg-black/5 dark:bg-white/10")}>{me.role}</span>
      </div>
      {items.map((item) => {
        const active = pathname === item.href.split("#")[0] && !item.href.includes("#");
        return (
          <Link key={item.href} href={item.href} onClick={onClose}
            className={cn("lg-nav-item flex items-center gap-2.5 px-3 py-1 rounded-full transition-all group",
              active ? "lg-nav-active text-text-main" : "text-text-muted hover:text-text-main")}>
            <span className={cn("material-symbols-outlined text-[16px]", active ? "fill-1" : "group-hover:text-primary transition-colors")}>{item.icon}</span>
            <span className="text-[13px] font-medium">{item.label}</span>
          </Link>
        );
      })}
    </div>
  );
}
