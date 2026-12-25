import { Check, CircleHelp, Copy, ExternalLink, ShieldCheck } from "lucide-react";
import { type ReactNode, useState } from "react";
import { Drawer, DrawerBody, DrawerContent, DrawerDescription, DrawerHandle, DrawerTitle } from "@/components/ui/drawer";
import { Segments } from "@/components/Flat";
import type { FixId } from "@/data";
import type { Spot } from "./LightMap";

type Page = { title: string; what: string; proof: ReactNode[]; code?: string; from?: string; assume?: string; fix?: { ids: FixId[]; title: string; note: string; cli: string; tf: string; undo: string; at: string } };

const DOOR: Page = {
  title: "Getting into the server",
  what: "Anyone on the internet can open a connection to this server on ports 22, 8080 and 3306.",
  assume: "We assume there is a stolen key, a weak login or a flaw in whatever listens there. A scan of settings can't see that.",
  proof: ["It has a public address, 203.0.113.10", "Its subnet has a route to an internet gateway, so replies get back out", "Block Public Access for the region is off", "The subnet's filter lets the traffic in and the replies out", "Its security group lets the whole internet in on these ports"],
  code: `"IpPermissions": [\n  { "FromPort": 22,   "IpRanges": [{ "CidrIp": "0.0.0.0/0" }] },\n  { "FromPort": 8080, "IpRanges": [{ "CidrIp": "0.0.0.0/0" }] },\n  { "FromPort": 3306, "IpRanges": [{ "CidrIp": "0.0.0.0/0" }] }\n]`,
  from: "ec2 DescribeSecurityGroups, read 12 minutes ago",
  fix: { ids: ["p22", "p8080", "p3306"], title: "Close all three ports to the internet", at: "Security group sg-0a1b2c3d4e5f60001",
    note: "Before you run it, make sure you can still reach the server another way, such as Session Manager. The app may use port 8080 for real visitors.",
    cli: "aws ec2 revoke-security-group-ingress \\\n  --region us-east-1 \\\n  --group-id sg-0a1b2c3d4e5f60001 \\\n  --security-group-rule-ids \\\n    sgr-0a1b2c3d4e5f60022 \\\n    sgr-0a1b2c3d4e5f68080 \\\n    sgr-0a1b2c3d4e5f63306",
    tf: 'resource "aws_security_group" "api" {\n  # remove the three ingress blocks that contain\n  # cidr_blocks = ["0.0.0.0/0"]\n}',
    undo: "aws ec2 authorize-security-group-ingress \\\n  --region us-east-1 --group-id sg-0a1b2c3d4e5f60001 \\\n  --ip-permissions file://before.json" },
};
const PAGES: Record<Spot, Page> = {
  p22: DOOR, p8080: DOOR, p3306: DOOR,
  server: DOOR,
  lb: { title: "Why the load balancer is shut", what: "It faces the internet, but its security group has no rule that lets the internet in on port 80.", proof: ["The load balancer is internet-facing", "It listens on port 80 and forwards to this server", "No security group rule allows port 80 from outside"], assume: "Opening port 80 would make this a fourth way in." },
  role: { title: "Taking over the server's role", what: "Any program on the server can ask AWS for the role's temporary keys. With those, the attacker acts as the Payments API role from anywhere.",
    proof: ["The server's profile holds acme-payments-api-prod-role", "The metadata service is on", "It also answers requests without a token, which makes this easier"], code: `"MetadataOptions": {\n  "HttpEndpoint": "enabled",\n  "HttpTokens": "optional"\n}`, from: "ec2 DescribeInstances, read 12 minutes ago",
    fix: { ids: ["imds"], title: "Require a token for the metadata service", at: "Server i-0a1b2c3d4e5f60001", note: "Worth doing, but it closes none of the three ways. It only makes this step harder.", cli: "aws ec2 modify-instance-metadata-options \\\n  --region us-east-1 \\\n  --instance-id i-0a1b2c3d4e5f60001 \\\n  --http-tokens required", tf: 'metadata_options {\n  http_tokens = "required"\n}', undo: "aws ec2 modify-instance-metadata-options \\\n  --region us-east-1 --instance-id i-0a1b2c3d4e5f60001 \\\n  --http-tokens optional" } },
  customer: { title: "Reading customer records", what: "The role may read every file in this bucket.", proof: ["The role's own policy allows it", "Nothing denies it: no deny in the role, the bucket policy or a boundary", "The bucket's files use Amazon's own key, so no key policy stands in the way"],
    code: `{\n  "Effect": "Allow",\n  "Action": ["s3:GetObject", "s3:ListBucket"],\n  "Resource": "arn:aws:s3:::acme-customer-records-prod/*"\n}`, from: "iam GetAccountAuthorizationDetails, read 12 minutes ago",
    fix: { ids: ["customer"], title: "Take customer records out of the role", at: "Role acme-payments-api-prod-role", note: "Check first whether the payments app reads this bucket. We can't see that from its settings.", cli: "aws iam put-role-policy \\\n  --role-name acme-payments-api-prod-role \\\n  --policy-name payments-storage \\\n  --policy-document file://without-customer-records.json", tf: "# aws_iam_role_policy.payments\n# remove the customer-records ARN from resources", undo: "aws iam put-role-policy \\\n  --role-name acme-payments-api-prod-role \\\n  --policy-name payments-storage \\\n  --policy-document file://before.json" } },
  policy: { title: "A bucket open to everyone", what: "Anyone on the internet can read every file in the payment backups. They don't need the server or an AWS account.", proof: ["The bucket policy allows everyone to read", "Block Public Access is off for the bucket and for the account", "No deny in the policy stands in the way"],
    code: `{\n  "Effect": "Allow",\n  "Principal": "*",\n  "Action": ["s3:GetObject"],\n  "Resource": "arn:aws:s3:::acme-payments-backups-prod/*"\n}`, from: "s3 GetBucketPolicy, read 12 minutes ago",
    fix: { ids: ["public"], title: "Make the backups private", at: "Bucket acme-payments-backups-prod", note: "This line is the whole policy, so the policy goes. The server can still read the backups through its role.", cli: "aws s3api delete-bucket-policy \\\n  --bucket acme-payments-backups-prod", tf: 'resource "aws_s3_bucket_public_access_block" "backups" {\n  bucket                  = aws_s3_bucket.backups.id\n  block_public_policy     = true\n  restrict_public_buckets = true\n}', undo: "aws s3api put-bucket-policy \\\n  --bucket acme-payments-backups-prod \\\n  --policy file://before.json" } },
  backups: null as unknown as Page,
};
PAGES.backups = PAGES.policy;

const Code = ({ children }: { children: string }) => (
  <pre tabIndex={0} className="mono overflow-x-auto rounded-xl border border-line bg-[#0b0a14]/90 p-4 text-[0.78rem] leading-[1.65] whitespace-pre text-[#d6d1ea]">{children}</pre>
);

export function StepSheet({ spot, onClose, closes, tried, onTry }: { spot: Spot | null; onClose: () => void; closes: (ids: FixId[]) => number; tried: boolean; onTry: (ids: FixId[]) => void }) {
  const [copied, setCopied] = useState(false);
  const page = spot ? PAGES[spot] : null;
  const [last, setLast] = useState<Page>(DOOR);
  if (page && page !== last) setLast(page);
  const p = page ?? last;
  const n = p.fix ? closes(p.fix.ids) : 0;
  return (
    <Drawer open={spot !== null} onOpenChange={(o) => !o && onClose()}>
      <DrawerContent className="max-w-[66rem] overflow-visible" glass={{ frost: 0.94, radius: 30 }}>
        <DrawerHandle />
        <DrawerBody className="grid gap-x-10 gap-y-7 px-7 pb-8 md:grid-cols-[1.02fr_1fr] md:px-9">
          <section className="min-w-0">
            <DrawerTitle className="heading text-[1.5rem]">{p.title}</DrawerTitle>
            <DrawerDescription className="mt-2 max-w-[52ch] text-[0.9375rem] leading-relaxed text-[#cfcbe3]">{p.what}</DrawerDescription>
            {p.assume && <p className="mt-3 flex max-w-[54ch] gap-2.5 text-[0.875rem] text-honey"><CircleHelp size={17} className="mt-[3px] shrink-0" aria-hidden />{p.assume}</p>}
            <h3 className="heading mt-6 text-[0.9688rem]">How we know</h3>
            <ul className="mt-2.5 grid gap-1.5 text-[0.875rem] text-[#dcd8ee]">
              {p.proof.map((x, i) => <li key={i} className="flex gap-2.5"><Check size={16} className="mt-[4px] shrink-0 text-beam" aria-hidden />{x}</li>)}
            </ul>
            {p.code && <figure className="mt-4"><Code>{p.code}</Code><figcaption className="mt-2 text-[0.8125rem] text-muted">{p.from}</figcaption></figure>}
          </section>
          {p.fix && (
            <section className="min-w-0 md:border-l md:border-line md:pl-10">
              <h3 className="heading text-[1.125rem]">{p.fix.title}</h3>
              <p className="mt-1 text-[0.875rem] text-muted">{p.fix.at}</p>
              <p className={`mt-3 flex items-center gap-2 text-[0.9375rem] font-medium ${n ? "text-fern" : "text-honey"}`}>{n ? <ShieldCheck size={18} aria-hidden /> : <CircleHelp size={18} aria-hidden />}{n ? `Closes ${n} of the 3 ways` : "Closes none of the 3 ways"}</p>
              <p className="mt-2 text-[0.875rem] text-[#cfcbe3]">{p.fix.note}</p>
              <Segments key={p.title} label="How to make the change" className="mt-5" tabs={[["Command", <Code key="c">{p.fix.cli}</Code>], ["Terraform", <Code key="t">{p.fix.tf}</Code>], ["Undo", <Code key="u">{p.fix.undo}</Code>]]} />
              <div className="mt-5 flex flex-wrap gap-2.5">
                <button type="button" onClick={() => onTry(p.fix!.ids)} className="h-10 rounded-full bg-violet px-5 text-[0.875rem] font-semibold text-white transition-[background-color,transform] duration-150 hover:bg-[#8b50f5] active:scale-[0.97]">{tried ? "Put it back" : "Try it on the map"}</button>
                <button type="button" onClick={() => { navigator.clipboard?.writeText(p.fix!.cli); setCopied(true); setTimeout(() => setCopied(false), 1600); }} className="flex h-10 items-center gap-2 rounded-full border border-[rgb(217_204_255/0.22)] px-4 text-[0.875rem] font-medium transition-[background-color,transform] duration-150 hover:bg-white/5 active:scale-[0.97]"><Copy size={15} aria-hidden />{copied ? "Copied" : "Copy command"}</button>
                <button type="button" className="flex h-10 items-center gap-2 rounded-full border border-[rgb(217_204_255/0.22)] px-4 text-[0.875rem] font-medium transition-[background-color,transform] duration-150 hover:bg-white/5 active:scale-[0.97]"><ExternalLink size={15} aria-hidden />Open in AWS</button>
              </div>
              <p className="mt-4 text-[0.8125rem] text-muted">CloudSentinel only reads. You make the change, then it checks again.</p>
            </section>
          )}
        </DrawerBody>
      </DrawerContent>
    </Drawer>
  );
}
