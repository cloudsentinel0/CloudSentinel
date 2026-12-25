import { useState } from "react";
import { Pick } from "@/components/Flat";
import { Pane } from "@/components/Glass";

export function Start({ scan }: { scan: () => void }) {
  const [profile, setProfile] = useState<string | null>("lab"); const [region, setRegion] = useState<string | null>("us-east-1"); const [service, setService] = useState<string | null>(null);
  return (
    <main className="relative grid min-h-dvh content-center overflow-hidden px-5 pt-24 pb-16">
      <div className="relative mx-auto w-[min(66rem,100%)]">
        <h1 className="display max-w-[13ch] text-[clamp(3rem,8.4vw,6.6rem)]">See how someone could get in</h1>
        <p className="mt-4 max-w-[54ch] text-[1.0938rem] text-[#c4c0da]">Pick a place to start. CloudSentinel follows every connection from there, and shows each way that leads to your data with the setting that proves it.</p>
        <div className="relative mt-9">
          {/* One beam, passing behind the glass. The glass bends it. */}
          <div aria-hidden className="pointer-events-none absolute top-1/2 left-1/2 h-[300px] w-[max(100vw,90rem)] -translate-x-1/2 -translate-y-1/2" style={{ background: "linear-gradient(180deg, transparent 0%, rgb(123 58 238 / .05) 26%, rgb(123 58 238 / .26) 43%, rgb(150 104 255 / .6) 48%, #d9ccff 49.4%, #ffffff 50%, #d9ccff 50.6%, rgb(150 104 255 / .6) 52%, rgb(123 58 238 / .26) 57%, rgb(123 58 238 / .05) 74%, transparent 100%)", maskImage: "linear-gradient(90deg, #000 0%, #000 46%, transparent 96%)" }} />
        <Pane radius={28} refraction={150} bezel={30} frost={0.2} blur={0.6} contentClassName="grid items-end gap-4 p-5 md:grid-cols-[1fr_1fr_1.15fr_auto]">
          <Pick label="AWS profile on this computer" items={{ lab: "acme-lab", audit: "acme-audit" }} value={profile} set={setProfile} placeholder="Choose a profile" />
          <Pick label="Region" items={{ "us-east-1": "us-east-1, N. Virginia", "eu-west-1": "eu-west-1, Ireland" }} value={region} set={setRegion} placeholder="Choose a region" />
          <Pick label="Start from" items={{ ec2: "EC2 servers", s3: "S3 buckets (next version)", iam: "IAM roles (next version)" }} value={service} set={setService} placeholder="Choose a service" later={["s3", "iam"]} />
          <button type="button" disabled={!service} onClick={scan} className="h-11 rounded-full bg-violet px-6 text-[0.875rem] font-semibold text-white transition-[background-color,transform,opacity] hover:bg-[#8b50f5] active:scale-[0.97] disabled:bg-[rgb(150_140_190/0.24)] disabled:text-[#b4b1c9]">Start scan</button>
        </Pane></div>
        <p className="mt-5 max-w-[66ch] text-[0.875rem] text-muted">It reads settings only. It never opens your files, never reads the value of a secret and never changes anything. Your AWS keys stay with the AWS tools on this computer.</p>
      </div>
    </main>
  );
}
