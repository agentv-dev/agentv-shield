"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";

const ITEMS: [string, string][] = [
  ["/", "Overview"], ["/events", "Events"], ["/analytics", "Spend & waste"], ["/devices", "Devices"],
  ["/policy", "Policy"], ["/alerts", "Alerts & exports"], ["/members", "Members"], ["/settings", "Settings"],
];

export function Nav() {
  const path = usePathname();
  return (
    <>
      {ITEMS.map(([href, label]) => {
        const on = href === "/" ? path === "/" : path.startsWith(href);
        return <Link key={href} href={href} className="nav" aria-current={on ? "page" : undefined}>{label}</Link>;
      })}
    </>
  );
}
