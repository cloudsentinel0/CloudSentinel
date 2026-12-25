import { type ReactNode, useState } from "react";
import { AccessSheet } from "@/components/AccessSheet";
import { Command } from "@/components/Copyable";
import { Pick, Segments } from "@/components/Flat";
import { Pane } from "@/components/Glass";

const quiet = "h-10 rounded-full border border-[rgb(217_204_255/0.22)] px-5 text-[0.875rem] font-medium whitespace-nowrap transition-transform duration-150 hover:bg-white/5 active:scale-[0.97]";
type Trouble = { what: string; say: string; command?: string; access?: boolean };
/** Pictures for step 9b: #start?state=ended and so on. */
const TROUBLE: Record<string, Trouble> = {
  ended: { what: "The sign-in for acme-lab has ended", say: "Sign in again in the terminal. Then come back here.", command: "aws sso login --profile acme-lab" },
  root: { what: "This is the root user", say: "It can do everything in the account. Please use a role that only reads.", access: true },
  key: { what: "AWS doesn't accept this key", say: "It may be deleted or switched off. Choose another profile, or make a new key." },
};

export function Start({ scan }: { scan: () => void }) {
  const asked = new URLSearchParams(location.hash.split("?")[1]);
  const state = asked.get("state") ?? "ready";
  const trouble = TROUBLE[state];
  const [profile, setProfile] = useState<string | null>(state === "none" ? null : "lab"); const [region, setRegion] = useState<string | null>(state === "ready" ? "us-east-1" : null); const [service, setService] = useState<string | null>(null);
  const [access, setAccess] = useState(asked.get("sheet") === "access");
  const setUp = <button type="button" onClick={() => setAccess(true)} className={quiet}>Set up read access</button>;
  return (
    <main className="relative grid min-h-dvh content-center overflow-hidden px-5 pt-24 pb-16">
      <div className="relative mx-auto w-[min(66rem,100%)]">
        <h1 className={`display max-w-[13ch] ${state === "none" ? "text-[clamp(2.4rem,5.4vw,4.35rem)]" : "text-[clamp(3rem,8.4vw,6.6rem)]"}`}>See how someone could get in</h1>
        {state === "none" ? <FirstTime setUp={setUp} /> : <>
          <p className="mt-4 max-w-[54ch] text-[1.0938rem] text-[#c4c0da]">Pick a place to start. CloudSentinel follows every connection from there, and shows each way that leads to your data with the setting that proves it.</p>
          <div className="relative mt-9">
            {/* One beam, passing behind the glass. The glass bends it. */}
            <div aria-hidden className="pointer-events-none absolute top-1/2 left-1/2 h-[300px] w-[max(100vw,90rem)] -translate-x-1/2 -translate-y-1/2" style={{ background: "linear-gradient(180deg, transparent 0%, rgb(123 58 238 / .05) 26%, rgb(123 58 238 / .26) 43%, rgb(150 104 255 / .6) 48%, #d9ccff 49.4%, #ffffff 50%, #d9ccff 50.6%, rgb(150 104 255 / .6) 52%, rgb(123 58 238 / .26) 57%, rgb(123 58 238 / .05) 74%, transparent 100%)", maskImage: "linear-gradient(90deg, #000 0%, #000 46%, transparent 96%)" }} />
            <Pane radius={28} refraction={150} bezel={30} frost={0.2} blur={0.6} contentClassName="grid items-end gap-4 p-5 md:grid-cols-[1fr_1fr_1.15fr_auto]">
              <Pick label="AWS profile on this computer" items={{ lab: "acme-lab", audit: "acme-audit" }} value={profile} set={setProfile} placeholder="Choose a profile" />
              <Pick label="Region" items={{ "us-east-1": "us-east-1, N. Virginia", "eu-west-1": "eu-west-1, Ireland" }} value={region} set={setRegion} placeholder="Choose a region" />
              <Pick label="Start from" items={{ ec2: "EC2 servers", s3: "S3 buckets (next version)", iam: "IAM roles (next version)" }} value={service} set={setService} placeholder="Choose a service" later={["s3", "iam"]} />
              <button type="button" disabled={!service || !region} onClick={scan} className="h-11 rounded-full bg-violet px-6 text-[0.875rem] font-semibold text-white transition-[background-color,transform,opacity] hover:bg-[#8b50f5] active:scale-[0.97] disabled:bg-[rgb(150_140_190/0.24)] disabled:text-[#b4b1c9]">Start scan</button>
            </Pane>
          </div>
          {trouble ? <TroublePlate {...trouble} setUp={setUp} /> : <p className="mt-5 text-[0.9375rem] text-[#c4c0da]">Account <span className="tabular-nums">1111 2222 3333</span>, as role CloudSentinelRead, in us-east-1</p>}
          {!trouble && <p className="mt-2 max-w-[66ch] text-[0.875rem] text-muted">It reads settings only. It never opens your files, never reads the value of a secret and never changes anything. Your AWS keys stay with the AWS tools on this computer.</p>}
        </>}
      </div>
      <AccessSheet open={access} setOpen={setAccess} />
    </main>
  );
}

function TroublePlate({ what, say, command, access, setUp }: Trouble & { setUp: ReactNode }) {
  return (
    <section className="plate relative mt-5 grid items-center gap-x-8 gap-y-4 px-6 py-5 md:grid-cols-[1fr_auto]" role="status">
      <div className="min-w-0"><h2 className="heading text-[1.125rem]">{what}</h2><p className="mt-0.5 text-[0.9375rem] text-[#c4c0da]">{say}</p></div>
      <div className="flex min-w-0 flex-wrap items-center gap-3">{command && <div className="min-w-0 max-md:w-full md:w-[25rem]"><Command text={command} /></div>}{access ? setUp : null}<button type="button" className={quiet}>Check again</button></div>
    </section>
  );
}

function FirstTime({ setUp }: { setUp: ReactNode }) {
  const steps = [
    { title: "Sign in with the AWS tools", body: <><p className="mb-3 text-[0.9063rem] text-[#c4c0da]">Run one of these in the terminal. Which one depends on how you get into AWS.</p>
      <Segments label="Kind of account" tabs={[["Browser", <Command key="a" text="aws login" />], ["Identity Center", <Command key="b" text="aws configure sso" />], ["Access keys", <Command key="c" text="aws configure" />]]} /></> },
    { title: "Let it only read", body: <><p className="mb-4 text-[0.9063rem] text-[#c4c0da]">Make a role that can read settings and nothing else. You copy three commands.</p>{setUp}</> },
    { title: "Come back here", body: <><p className="mb-4 text-[0.9063rem] text-[#c4c0da]">Your profiles show up as soon as the AWS tools have saved them.</p><button type="button" className="h-10 rounded-full bg-violet px-5 text-[0.875rem] font-semibold transition-[background-color,transform] duration-150 hover:bg-[#8b50f5] active:scale-[0.97]">Check again</button></> },
  ];
  return (
    <>
      <p className="mt-4 max-w-[58ch] text-[1.0938rem] text-[#c4c0da]">No AWS sign-in found on this computer. The AWS tools keep them, CloudSentinel never asks for keys.</p>
      <ol className="plate mt-8 grid md:grid-cols-[1.25fr_1fr_1fr]">
        {steps.map((s, i) => <li key={s.title} className="min-w-0 border-line p-6 max-md:[&+li]:border-t md:[&+li]:border-l"><h2 className="heading mb-1.5 text-[1.125rem]">{i + 1}. {s.title}</h2>{s.body}</li>)}
      </ol>
    </>
  );
}
