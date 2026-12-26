import { Link, useNavigate } from "@tanstack/react-router";
import { useState } from "react";
import { Refused } from "../../api/client";
import { type Checked, type Scan, useCheck, useProfiles, useStartScan } from "../../api/queries";
import { Button } from "../../parts/Button";
import { Pane } from "../../parts/Glass";
import { Name } from "../../parts/Name";
import { visible } from "../../parts/names";
import { Pick } from "../../parts/Pick";
import { Problem } from "../../parts/Problem";
import { moment } from "../../parts/when";
import { type Access, SetUpAccess } from "../Access";
import { FirstTime } from "./FirstTime";
import { HOW, isRegion, place, spaced } from "./words";

const SERVICES = [
  { value: "ec2", label: "EC2 servers" },
  { value: "s3", label: "S3 buckets (next version)", later: true },
  { value: "iam", label: "IAM roles (next version)", later: true },
];

/** Nothing is chosen for the person: not the profile, not the region, not the service. */
export function Start({ access }: { access: Access }) {
  const [name, setName] = useState<string | null>(null);
  const [region, setRegion] = useState<string | null>(null);
  const [service, setService] = useState<string | null>(null);
  const profiles = useProfiles();
  const profile = profiles.data?.find((one) => one.name === name) ?? null;
  const check = useCheck(profile);
  const start = useStartScan();
  const navigate = useNavigate();

  const known = check.data;
  const missing = !profile
    ? "Choose a profile first"
    : !known
      ? "First AWS has to say who this is"
      : !region || !isRegion(region)
        ? "Choose a region first"
        : !service
          ? "Choose a service first"
          : null;
  const running = refusal(start.error)?.code === "scan_running" ? refusal(start.error)?.scan : null;
  const show = (scan: string) => void navigate({ to: "/scan/$scan", params: { scan } });

  const none = profiles.data?.length === 0;
  const trouble = refusal(profiles.error ?? check.error ?? start.error);
  const again = profiles.error ? profiles.refetch : check.error ? check.refetch : null;
  const root = trouble?.code === "root_user";

  function begin() {
    if (!profile || !region) return;
    start.mutate({ profile: profile.name, region, service: "ec2" }, { onSuccess: (scan) => show(scan.id) });
  }

  return (
    <main className="relative grid min-h-dvh content-center overflow-hidden px-5 pt-24 pb-16">
      <div className="relative mx-auto w-[min(66rem,100%)]">
        <h1 className={`display max-w-[13ch] ${none ? "text-display" : "text-hero"}`}>
          See how someone could get in
        </h1>
        {none && <FirstTime again={profiles.refetch} setUp={() => access.set(true)} />}
        {!none && (
          <>
            <p className="mt-4 max-w-[54ch] text-[1.0938rem] text-soft">
              Pick a place to start. CloudSentinel follows every connection from there, and shows each way
              that leads to your data with the setting that proves it.
            </p>
            <div className="relative mt-9">
              <div
                aria-hidden
                className="beam-behind pointer-events-none absolute top-1/2 left-1/2 h-[300px] w-[max(100vw,90rem)] -translate-x-1/2 -translate-y-1/2"
              />
              <Pane
                radius={28}
                refraction={150}
                bezel={30}
                frost={0.2}
                blur={0.6}
                contentClassName="grid items-end gap-4 p-5 md:grid-cols-[1fr_1fr_1.15fr_auto]"
              >
                <Pick
                  label="AWS profile on this computer"
                  placeholder={
                    profiles.isPending
                      ? "Looking for profiles"
                      : profiles.data
                        ? "Choose a profile"
                        : "No profile found"
                  }
                  shut={!profiles.data?.length}
                  choices={(profiles.data ?? []).map((one) => ({
                    value: `name:${one.name}`, // the keys from the terminal have no name, and an empty value means "nothing"
                    label: visible(one.name) || HOW.environment,
                    ...(one.name && {
                      show: <Name of={one.name} whole />,
                      brief: <Name of={one.name} />,
                      small: HOW[one.kind],
                    }),
                  }))}
                  value={name === null ? null : `name:${name}`}
                  set={(value) => {
                    setName(value.slice("name:".length));
                    setRegion(null); // another account may not have it
                    start.reset();
                  }}
                />
                {known?.regions === null ? (
                  <RegionField value={region ?? ""} set={setRegion} />
                ) : (
                  <Pick
                    label="Region"
                    placeholder="Choose a region"
                    shut={!known}
                    choices={(known?.regions ?? [])
                      .filter((one) => one.on)
                      .map((one) => ({ value: one.name, label: place(one.name) }))}
                    value={region}
                    set={(value) => {
                      setRegion(value);
                      start.reset();
                    }}
                  />
                )}
                <Pick
                  label="Start from"
                  placeholder="Choose a service"
                  choices={SERVICES}
                  value={service}
                  set={setService}
                />
                {running ? (
                  <Button className="h-11 px-6" onClick={() => show(running)}>
                    Show it
                  </Button>
                ) : (
                  <Button
                    className="h-11 px-6"
                    waits={missing !== null || start.isPending}
                    aria-describedby="missing"
                    onClick={begin}
                  >
                    Start scan
                  </Button>
                )}
              </Pane>
              <span id="missing" className="sr-only">
                {missing}
              </span>
            </div>
            <div className="relative mt-5 min-h-6 text-[0.9375rem] text-soft" aria-live="polite">
              {check.isFetching ? (
                "Asking AWS who this is"
              ) : trouble ? (
                <Problem what={trouble.what} next={trouble.do} command={trouble.command}>
                  {root && (
                    <Button quiet onClick={() => access.set(true)}>
                      Set up read access
                    </Button>
                  )}
                  {again && (
                    <Button quiet onClick={() => void again()}>
                      Check again
                    </Button>
                  )}
                </Problem>
              ) : known ? (
                <>
                  <Account known={known} region={region} />
                  {known.last_scan && <LastScan scan={known.last_scan} />}
                </>
              ) : null}
            </div>
            {!trouble && (
              <p className="mt-2 max-w-[66ch] text-small text-muted">
                It reads settings only. It never opens your files, never reads the value of a secret and never
                changes anything. Your AWS keys stay with the AWS tools on this computer.
              </p>
            )}
          </>
        )}
      </div>
      <SetUpAccess
        key={known?.number} // a number typed for another account doesn't stay
        {...access}
        number={known?.number}
        profile={profile?.name ?? null}
        region={region && isRegion(region) ? region : (profile?.region ?? null)}
        taken={profiles.data?.map((one) => one.name) ?? []}
        root={root}
      />
    </main>
  );
}

const refusal = (error: unknown) => (error instanceof Refused ? error.problem : null);

function Account({ known, region }: { known: Checked; region: string | null }) {
  const [kind, ...name] = known.who.split("/");
  return (
    <>
      Account <span className="whitespace-nowrap tabular-nums">{spaced(known.number)}</span>, as {kind}{" "}
      <Name of={name.join("/")} />
      {region && isRegion(region) ? `, in ${region}` : null}
      {known.hint && <span className="mt-1 block max-w-[66ch]">{known.hint}</span>}
    </>
  );
}

function LastScan({ scan }: { scan: Scan }) {
  const link = "text-text underline underline-offset-4";
  if (scan.status === "running")
    return (
      <span className="mt-1 block">
        A scan is running.{" "}
        <Link to="/scan/$scan" params={{ scan: scan.id }} className={link}>
          Show it
        </Link>
      </span>
    );
  return (
    <span className="mt-1 block">
      Last read on {moment(scan.started_at, Date.now())}, in {scan.region}.{" "}
      <Link
        to="/a/$account/$region/read"
        params={{ account: scan.account, region: scan.region }}
        className={link}
      >
        Show that result
      </Link>
    </span>
  );
}

/** Some sign-ins may not ask which regions there are. */
function RegionField({ value, set }: { value: string; set: (value: string) => void }) {
  return (
    <label className="grid min-w-0 gap-1.5">
      <span className="pl-1 text-tiny text-label">Region</span>
      <input
        value={value}
        onChange={(event) => set(event.target.value.trim())}
        placeholder="Type a region, like us-east-1"
        name="region"
        autoComplete="off"
        spellCheck={false}
        className="h-11 w-full min-w-0 rounded-full border border-beam/20 bg-control px-4 text-[0.9063rem] font-medium transition-colors duration-150 placeholder:text-dim hover:border-beam/45"
      />
    </label>
  );
}
