import { useState } from "react";
import { Button } from "../../parts/Button";
import { Command } from "../../parts/Copy";
import { Segments } from "../../parts/Segments";

/** Nobody is signed in on this computer: three steps to the first scan. */
export function FirstTime({ again, setUp }: { again: () => Promise<unknown>; setUp: () => void }) {
  const [looked, note] = useState<"no" | "now" | "nothing">("no");
  async function look() {
    note("now");
    await again();
    note("nothing"); // still here, so nothing was found
  }
  const steps = [
    {
      title: "Sign in with the AWS tools",
      say: "Run one of these in the terminal. Which one depends on how you get into AWS.",
      act: (
        <Segments
          label="Kind of account"
          tabs={[
            ["Browser", <Command key="login" text="aws login" />],
            ["Identity Center", <Command key="sso" text="aws configure sso" />],
            ["Access keys", <Command key="keys" text="aws configure" />],
          ]}
        />
      ),
    },
    {
      title: "Let it only read",
      say: "Make a role that can read settings and nothing else. You copy three commands.",
      act: (
        <Button quiet onClick={setUp}>
          Set up read access
        </Button>
      ),
    },
    {
      title: "Come back here",
      say: "Your profiles show up as soon as the AWS tools have saved them.",
      act: (
        <>
          <Button waits={looked === "now"} onClick={() => void look()}>
            Check again
          </Button>
          <p role="status" className="mt-3 text-small text-muted">
            {looked === "nothing" && "Still no sign-in found."}
          </p>
        </>
      ),
    },
  ];
  return (
    <>
      <p className="mt-4 max-w-[58ch] text-[1.0938rem] text-soft">
        No AWS sign-in found on this computer. The AWS tools keep them, CloudSentinel never asks for keys.
      </p>
      <ol className="plate mt-8 grid md:grid-cols-[1.25fr_1fr_1fr]">
        {steps.map(({ title, say, act }, i) => (
          <li key={title} className="min-w-0 border-line p-6 max-md:[&+li]:border-t md:[&+li]:border-l">
            <h2 className="heading mb-1.5 text-[1.125rem]">
              {i + 1}. {title}
            </h2>
            <p className="mb-4 text-[0.9063rem] text-soft">{say}</p>
            {act}
          </li>
        ))}
      </ol>
    </>
  );
}
