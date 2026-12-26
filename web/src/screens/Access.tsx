import { useState } from "react";
import policy from "../../../src/cloudsentinel/collect/scanner-policy.json";
import { Copy } from "../parts/Copy";
import { Sheet } from "../parts/Sheet";

export interface Access {
  open: boolean;
  set: (open: boolean) => void;
}

interface Props extends Access {
  /** What we know already. The person can still change the number. */
  number?: string | undefined;
  /** The sign-in that will take the role. An empty name: the keys from the terminal. */
  profile?: string | null;
  region?: string | null;
  /** Names that the AWS files have already. Two profiles with one name, and no AWS tool can read them any more. */
  taken?: string[];
  /** AWS never lets the root user take a role. */
  root?: boolean;
}

const [read, never] = policy.Statement;

/** The policy is the file that our own tests check, so the two can't differ. */
export function SetUpAccess({ open, set, number, profile, region, taken = [], root = false }: Props) {
  const [typed, type] = useState<string | null>(null);
  const shown = typed ?? number ?? "";
  const account = /^\d{12}$/.test(shown) ? shown : "YOUR-ACCOUNT-NUMBER";
  const name = free(taken);
  const steps = [
    {
      title: "Make the policy",
      say: `${read?.Action.length} permissions that only read settings. ${never?.Action.length} more are denied by name, such as opening files or reading secret values.`,
      show: JSON.stringify(policy, null, 2),
      copy: `aws iam create-policy --policy-name CloudSentinelRead --policy-document '${JSON.stringify(policy)}'`,
      button: "Copy the command",
    },
    {
      title: "Make the role",
      say: "A role that holds this policy and nothing else. Run it with a sign-in that may create roles.",
      show: role(account),
      button: "Copy the commands",
    },
    {
      title: "Add a profile",
      say: `Put these lines at the end of the file ~/.aws/config. Then choose the profile ${name}.${
        root ? " The root user can’t take a role, so name another sign-in there." : ""
      }`,
      show: [
        `[profile ${name}]`,
        `role_arn = arn:aws:iam::${account}:role/CloudSentinelRead`,
        profile === ""
          ? "credential_source = Environment"
          : `source_profile = ${(!root && profile) || "YOUR-PROFILE"}`,
        `region = ${region || "us-east-1"}`,
      ].join("\n"),
      button: "Copy the lines",
    },
  ];
  return (
    <Sheet
      open={open}
      set={set}
      title="Set up read access"
      say="You run these yourself, once per account. CloudSentinel can’t change anything in AWS."
      beside={
        <label className="grid gap-1.5 text-tiny text-label">
          Your account number
          <input
            value={shown}
            onChange={(event) => type(event.target.value.replace(/\D/g, "").slice(0, 12))}
            name="account"
            inputMode="numeric"
            autoComplete="off"
            placeholder="12 digits"
            className="mono h-11 w-[13rem] rounded-full border border-beam/20 bg-control px-4 text-small text-text placeholder:text-dim"
          />
        </label>
      }
    >
      <ol className="mt-7 grid gap-x-7 gap-y-8 md:grid-cols-3">
        {steps.map((step, i) => (
          <li key={step.title} className="flex min-w-0 flex-col">
            <h3 className="heading text-[1.0625rem]">
              {i + 1}. {step.title}
            </h3>
            <p className="mt-1 text-small text-soft md:min-h-[4.8em]">{step.say}</p>
            <pre
              tabIndex={0}
              className="mono mt-3 mb-3 h-[168px] overflow-auto rounded-[14px] bg-well p-4 leading-[1.65]"
            >
              {step.show}
            </pre>
            <Copy text={step.copy ?? step.show} quiet>
              {step.button}
            </Copy>
          </li>
        ))}
      </ol>
      <p className="mt-7 border-t border-line pt-4 text-small text-muted">
        AWS’s own SecurityAudit policy works too. It reads more than we need. Don’t use ReadOnlyAccess, it can
        open your files.
      </p>
    </Sheet>
  );
}

function role(account: string): string {
  const trust = {
    Version: "2012-10-17",
    Statement: [
      { Effect: "Allow", Principal: { AWS: `arn:aws:iam::${account}:root` }, Action: "sts:AssumeRole" },
    ],
  };
  return `aws iam create-role \\
  --role-name CloudSentinelRead \\
  --assume-role-policy-document '${JSON.stringify(trust)}'
aws iam attach-role-policy \\
  --role-name CloudSentinelRead \\
  --policy-arn arn:aws:iam::${account}:policy/CloudSentinelRead`;
}

function free(taken: string[]): string {
  let name = "cloudsentinel";
  for (let n = 2; taken.includes(name); n++) name = `cloudsentinel-${n}`;
  return name;
}
