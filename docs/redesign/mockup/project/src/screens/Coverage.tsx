import { Copy } from "lucide-react";
import { useState } from "react";

const ROWS = [
  { name: "Servers and network", ok: 61, no: 0, say: "Servers, disks, subnets, routes, filters and security groups in us-east-1" },
  { name: "Roles and permissions", ok: 5, no: 0, say: "Every role, user, group and policy in the account" },
  { name: "Load balancers", ok: 6, no: 0, say: "Listeners, rules and targets" },
  { name: "S3 buckets", ok: 38, no: 1, say: "Settings of 11 buckets. No file was opened or listed" },
  { name: "Secrets and parameters", ok: 14, no: 0, say: "Names, tags and policies. Never the values" },
  { name: "Encryption keys", ok: 9, no: 1, say: "Key policies and grants" },
  { name: "Databases", ok: 8, no: 0, say: "Network, login and sharing settings" },
  { name: "Organization", ok: 0, no: 1, say: "Limits set above this account" },
];
const GAPS = [
  { what: "The key policy of alias/build-secrets", means: "build-runner stays at “might”. The key may stop the attacker.", need: "kms:GetKeyPolicy" },
  { what: "The bucket policy of acme-legal-archive", means: "We can't say who else may read this bucket.", need: "s3:GetBucketPolicy" },
  { what: "The organization's limits", means: "They could close ways we show as open. They can't open new ones.", need: "organizations:DescribePolicy" },
];

export function Coverage() {
  const [copied, setCopied] = useState(false);
  return (
    <main className="mx-auto w-[min(76rem,100%-2.5rem)] pt-28 pb-24">
      <h1 className="display text-[clamp(2.4rem,5.4vw,4.35rem)]">We read 141 settings and missed three</h1>
      <p className="mt-3 max-w-[64ch] text-[1.0313rem] text-[#c4c0da]">AWS refused three calls. Nothing we missed is counted as fine: each gap is listed here with the result it affects.</p>
      <div className="mt-10 grid gap-x-14 gap-y-12 lg:grid-cols-[1fr_1.05fr]">
        <section>
          <h2 className="heading text-[1.25rem]">What we couldn't read</h2>
          <ul className="mt-4 grid gap-5">
            {GAPS.map((g) => (<li key={g.need} className="border-l-2 border-honey/70 pl-4"><span className="font-[540]">{g.what}</span><span className="mt-0.5 block text-[0.9063rem] text-muted">{g.means}</span><span className="mono mt-1.5 block text-honey">{g.need}</span></li>))}
          </ul>
          <button type="button" onClick={() => { setCopied(true); setTimeout(() => setCopied(false), 1600); }} className="mt-6 flex h-10 items-center gap-2 rounded-full bg-violet px-5 text-[0.875rem] font-semibold transition-[background-color,transform] hover:bg-[#8b50f5] active:scale-[0.97]"><Copy size={15} aria-hidden />{copied ? "Copied" : "Copy the missing permissions"}</button>
        </section>
        <section className="plate overflow-hidden">
          <table className="w-full text-left text-[0.9063rem]">
            <thead className="text-[0.8125rem] text-muted"><tr><th className="px-6 pt-5 pb-2 font-medium">Read from</th><th className="px-3 pt-5 pb-2 text-right font-medium">Answered</th><th className="px-6 pt-5 pb-2 text-right font-medium">Refused</th></tr></thead>
            <tbody>{ROWS.map((r) => (<tr key={r.name} className="border-t border-line align-top"><td className="px-6 py-3"><span className="font-[540]">{r.name}</span><span className="block text-[0.8125rem] text-muted">{r.say}</span></td><td className="px-3 py-3 text-right tabular-nums">{r.ok}</td><td className={`px-6 py-3 text-right tabular-nums ${r.no ? "font-semibold text-honey" : "text-muted"}`}>{r.no}</td></tr>))}</tbody>
          </table>
        </section>
      </div>
    </main>
  );
}
