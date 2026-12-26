import { useState } from "react";
import { Drawer, DrawerBody, DrawerContent, DrawerDescription, DrawerHandle, DrawerTitle } from "@/components/ui/drawer";
import policy from "@/scanner-policy.json";
import { CopyButton } from "./Copyable";

const POLICY = JSON.stringify(policy, null, 2);
const Box = ({ children }: { children: string }) => <pre tabIndex={0} className={`mono mt-3 overflow-auto rounded-[14px] bg-[#0d0b18] p-4 leading-[1.65] h-[168px]`}>{children}</pre>;

export function AccessSheet({ open, setOpen }: { open: boolean; setOpen: (o: boolean) => void }) {
  const [number, setNumber] = useState("");
  const account = /^\d{12}$/.test(number) ? number : "YOUR-ACCOUNT-NUMBER";
  const trust = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::${account}:root"},"Action":"sts:AssumeRole"}]}`;
  const role = `aws iam create-role \\\n  --role-name CloudSentinelRead \\\n  --assume-role-policy-document '${trust}'\naws iam attach-role-policy \\\n  --role-name CloudSentinelRead \\\n  --policy-arn arn:aws:iam::${account}:policy/CloudSentinelRead`;
  const config = `[profile cloudsentinel]\nrole_arn = arn:aws:iam::${account}:role/CloudSentinelRead\nsource_profile = acme-lab\nregion = us-east-1`;
  const steps = [
    { title: "Make the policy", say: "115 permissions that only read settings. 24 more are denied by name, such as opening files or reading secret values.", code: POLICY, copy: `aws iam create-policy --policy-name CloudSentinelRead --policy-document '${JSON.stringify(policy)}'`, label: "Copy the command" },
    { title: "Make the role", say: "A role that holds this policy and nothing else. Run it with a sign-in that may create roles.", code: role, copy: role, label: "Copy the commands" },
    { title: "Add a profile", say: "Put these lines at the end of the file ~/.aws/config. Then choose the profile cloudsentinel.", code: config, copy: config, label: "Copy the lines" },
  ];
  return (
    <Drawer open={open} onOpenChange={setOpen}>
      <DrawerContent className="max-w-[76rem] rounded-[30px]" glass={{ frost: 0.94, radius: 30, refraction: 60 }}>
        <DrawerHandle />
        <DrawerBody className="px-8 pb-7 max-md:px-5">
          <div className="flex flex-wrap items-end justify-between gap-5">
            <div><DrawerTitle className="heading text-[1.5rem]">Set up read access</DrawerTitle><DrawerDescription className="mt-1.5 max-w-[60ch] text-[0.9375rem] text-[#c4c0da]">You run these yourself, once per account. CloudSentinel can't change anything in AWS.</DrawerDescription></div>
            <label className="grid gap-1.5 text-[0.8125rem] text-[#d3cfe6]">Your account number
              <input value={number} onChange={(e) => setNumber(e.target.value.replace(/\D/g, "").slice(0, 12))} inputMode="numeric" placeholder="12 digits" className="mono h-11 w-[13rem] rounded-full border border-[rgb(226_214_255/0.2)] bg-[#141122] px-4 text-[0.875rem]" /></label>
          </div>
          <ol className="mt-7 grid gap-x-7 gap-y-8 md:grid-cols-3">
            {steps.map((s, i) => (
              <li key={s.title} className="flex min-w-0 flex-col">
                <span className="heading text-[1.0625rem]">{i + 1}. {s.title}</span><span className="mt-1 text-[0.875rem] text-[#c4c0da] md:min-h-[4.8em]">{s.say}</span>
                <Box>{s.code}</Box><span className="mt-3"><CopyButton text={s.copy} label={s.label} /></span>
              </li>
            ))}
          </ol>
          <p className="mt-7 border-t border-line pt-4 text-[0.875rem] text-muted">AWS's own SecurityAudit policy works too. It reads more than we need. Don't use ReadOnlyAccess, it can open your files.</p>
        </DrawerBody>
      </DrawerContent>
    </Drawer>
  );
}
