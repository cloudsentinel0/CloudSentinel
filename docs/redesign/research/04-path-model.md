> Copied into the repo on 2026-12-24 as a research note. Facts were checked on that date; re-check anything dated before you rely on it.

# The attack-path model: how to represent, build, search, rank and measure paths

Research date: 2026-12-24. Read-only. No AWS call, no scanner and no cloned code was run.

**How to read the labels**

- A link after a claim means I opened that source. Code links are pinned to the exact commit I read.
- **My reading** = I read the code or paper and worked out the behaviour, but did not run it.
- **Design** = my recommendation. It has no source because it is a proposal.
- **Textbook** = a standard computer-science result that I did not look up again.
- **Abstract only** or **not opened** = I am passing the claim on without having checked the full text.
- **Main session** = measured in the main working session, not by the author of this report.

---

## 1. Short answers

**What will a path look like?** An ordered list of steps from an entry point to something valuable. Each step says which rule fired, what it needed, what the attacker gained, and which raw AWS response proves it. Example in one line: `Internet -> web-01 (port 443) -> web-role -> customer-exports bucket`.

**How is it made?** Start with what an attacker can already touch. Apply small rules, one per AWS API call, until no rule gives anything new. Record every rule that fired. Then pull the shortest proof for each valuable target out of that record. This is called a *fixed point*, and it is the model I recommend.

**Where is research still needed?** Finding a route through a graph is solved. Three things are not:

1. **Rules that can be checked, and a fair test for them.** The public technique catalogue writes its preconditions as sentences, and I found no public benchmark that tests cloud path tools on safe look-alikes and on "unknown".
2. **Completeness.** AWS now lists about 24,000 permissions (my count from its [service reference](https://servicereference.us-east-1.amazonaws.com/)). I found no public, reviewed list of which ones hand an attacker new access.
3. **Ranking and foothold likelihood.** I found no public data on how often each cloud path is really used. I would not start here.

Items 1 and 2 are realistic for two people. Item 3 is not.

**One field test should shape the whole design.** In 2015, researchers compared the predictions of MulVAL, a well-known attack-graph tool, with what two teams of human attackers did to 199 machines in a two-day exercise. Machines the tool called *impossible* to compromise were more than three times as likely to be compromised as those it called *possible*. The authors mainly blame wrong scanner data and how the tool interpreted it ([Sommestad and Sandström 2015](https://doi.org/10.1108/ICS-06-2014-0036), abstract only). The lesson I take: put the effort into correct facts and preconditions, not into a cleverer search. And treat "no path found" as the riskiest answer the tool can give.

---

## 2. How existing tools do it

### 2.1 Side by side

Sources for every cell are in 2.2.

| Tool | Nodes and edges | How an edge is made | Technique needing several permissions | Search and limits | Same path twice | Score | Uncertainty |
|---|---|---|---|---|---|---|---|
| **Cleave** | Resources; 16 walkable relations, 6 kept as context | Code evaluates policies, then writes the edge | Folded into one edge, checked on one principal | Yen's k-shortest paths, 6 hops, 5 per pair | Key = source, target, relation types | Hand-set weights, 0 to 10 | Certain or Possible |
| **AWSHound + BloodHound** | 20 node kinds; 156 edge kinds, 36 walkable | Offline policy evaluation | "Composite" edge built from raw permission edges | BloodHound shortest path | Edge key = start, end, kind | None in AWSHound; BloodHound uses exposure and impact | Unknown Allow kept and marked; unknown Deny dropped |
| **Prowler** | Cartography graph plus an Internet node | Raw Allow statements | Several conditions on the same principal | 90 hand-written queries; not chained | None found | None | "Candidate for manual review" |
| **Cartography** | AWS inventory graph | Any-of permission list per relation | Not supported (any-of only) | None found in the parts I read | Graph merge | None | Conditions copied onto trust edges |
| **PMapper** | Only IAM users and roles | Per-service checkers | Checked on the same source | Breadth-first, one path per node | One path per node | None | Text note for MFA |
| **awspx** | Resources plus "pattern" nodes | Attack definitions, re-run until nothing new | Needed actions may sit on different principals | Up to 5 rounds | Keeps cheapest route to admin | Number of commands | Skips conditional actions by default |
| **TAC** (paper) | Entities and permission flows | 219 flow templates | One permission turns on one flow (my reading) | Fixed point | Not described | None | Separate "greybox" mode asks questions |

### 2.2 Notes and sources

**Cleave (MIT)**

- A path starts from something external or from a principal assumed to be compromised, and ends at admin or sensitive data. Each hop stores its reason, evidence, confidence and alternatives ([model.py](https://github.com/Piyush-4007/Cleave/blob/1fbb5ab27da7e8349f1ff672a129e07783c3c672/backend/cleave/paths/model.py)).
- It separates relations you can walk from context. "Can pass role" is context, because it is "a permission, not a completed step" ([search.py L28-L62](https://github.com/Piyush-4007/Cleave/blob/1fbb5ab27da7e8349f1ff672a129e07783c3c672/backend/cleave/paths/search.py#L28-L62)).
- Limits are 6 hops and 5 paths per source and target pair, using NetworkX's Yen search ([search.py L20-L21](https://github.com/Piyush-4007/Cleave/blob/1fbb5ab27da7e8349f1ff672a129e07783c3c672/backend/cleave/paths/search.py#L20-L21), [L292](https://github.com/Piyush-4007/Cleave/blob/1fbb5ab27da7e8349f1ff672a129e07783c3c672/backend/cleave/paths/search.py#L292)).
- The search state is the resource plus what the attacker can do with it. Reading a Lambda function does not give you its role ([access.py](https://github.com/Piyush-4007/Cleave/blob/1fbb5ab27da7e8349f1ff672a129e07783c3c672/backend/cleave/paths/access.py)).
- A step that needs control, right after a step that only reached something, is lowered to Possible ([search.py L160-L161](https://github.com/Piyush-4007/Cleave/blob/1fbb5ab27da7e8349f1ff672a129e07783c3c672/backend/cleave/paths/search.py#L160-L161)).
- The launch edge checks PassRole, the launch action, role trust and the instance profile on one principal ([evaluated.py L442](https://github.com/Piyush-4007/Cleave/blob/1fbb5ab27da7e8349f1ff672a129e07783c3c672/backend/cleave/graph/evaluated.py#L442); my reading).
- Displayed IDs are rank numbers such as `PATH-001`, so they move between scans ([ranking.py L192](https://github.com/Piyush-4007/Cleave/blob/1fbb5ab27da7e8349f1ff672a129e07783c3c672/backend/cleave/paths/ranking.py#L192)). Its history uses the joined node list as the key instead ([history.py L88](https://github.com/Piyush-4007/Cleave/blob/1fbb5ab27da7e8349f1ff672a129e07783c3c672/backend/cleave/history.py#L88)).
- Routes with the same source, target and relation types count as variants of one path ([model.py L66-L68](https://github.com/Piyush-4007/Cleave/blob/1fbb5ab27da7e8349f1ff672a129e07783c3c672/backend/cleave/paths/model.py#L66-L68)). Scores add up hand-set weights, scaled to 0 to 10 ([policy.json](https://github.com/Piyush-4007/Cleave/blob/1fbb5ab27da7e8349f1ff672a129e07783c3c672/backend/cleave/paths/policy.json), [ranking.py L144](https://github.com/Piyush-4007/Cleave/blob/1fbb5ab27da7e8349f1ff672a129e07783c3c672/backend/cleave/paths/ranking.py#L144)).
- It checks a fix by editing a copy of the collected records and searching again ([verify.py](https://github.com/Piyush-4007/Cleave/blob/1fbb5ab27da7e8349f1ff672a129e07783c3c672/backend/cleave/remediation/verify.py)). This is worth copying.
- Its benchmark is self-made. A path counts as true if it touches a planted resource ([metrics.py L23-L33](https://github.com/Piyush-4007/Cleave/blob/1fbb5ab27da7e8349f1ff672a129e07783c3c672/backend/cleave/benchmark/metrics.py#L23-L33)).

**AWSHound (Apache-2.0) and BloodHound**

- 20 node kinds and 156 edge kinds, 36 of them walkable ([schema.json](https://github.com/AWSHound/AWSHound/blob/0033783f96c76529e6025de0a65017790218c4ea/schema/schema.json), [kinds.go L196](https://github.com/AWSHound/AWSHound/blob/0033783f96c76529e6025de0a65017790218c4ea/internal/graph/kinds.go#L196)). BloodHound's own AWS extension v0.0.6 lists 169 kinds, 37 walkable ([schema](https://bloodhound.specterops.io/opengraph/extensions/aws/schema.md)).
- BloodHound only walks "traversable" edges. Raw permission edges stay as evidence. Composite edges are built afterwards, for example DCSync from two separate rights ([edge types](https://bloodhound.specterops.io/resources/edges/traversable-edges), [analysis process](https://bloodhound.specterops.io/analyze-data/findings/analysis.md)).
- A capability that creates something can end at the account node "because the resource does not exist yet" ([schema](https://bloodhound.specterops.io/opengraph/extensions/aws/schema.md)). That is a shortcut: the new role itself never appears in the graph.
- The "can update other policy" composite needs the same source to both control and re-permission the target ([iam_manipulation_composites.go L96](https://github.com/AWSHound/AWSHound/blob/0033783f96c76529e6025de0a65017790218c4ea/internal/build/edges/iam_manipulation_composites.go#L96); my reading). An attack split over two principals is missed.
- Unknown Allows are kept as conditional and unknown Denies are dropped ([resolution.go L30-L58](https://github.com/AWSHound/AWSHound/blob/0033783f96c76529e6025de0a65017790218c4ea/internal/eval/resolution.go#L30-L58)). The authors say "We lean toward the attacker on unknowns" ([announcement](https://specterops.io/blog/2026/08/19/awshound-opensource-aws-opengraph-collector/)). So a definite Allow with an unknown Deny comes out looking unconditional ([factor.go L31-L46](https://github.com/AWSHound/AWSHound/blob/0033783f96c76529e6025de0a65017790218c4ea/internal/eval/factor.go#L31-L46); my reading).
- The same file keeps four facts apart: allow, unknown allow, deny, unknown deny. It can resolve them in the attacker's favour or the defender's. At this commit only a test uses the defender setting ([factor.go L8-L17](https://github.com/AWSHound/AWSHound/blob/0033783f96c76529e6025de0a65017790218c4ea/internal/eval/factor.go#L8-L17), [factor_test.go L80](https://github.com/AWSHound/AWSHound/blob/0033783f96c76529e6025de0a65017790218c4ea/internal/eval/factor_test.go#L80)).
- Edges with the same start, end and kind are merged, keeping the first ([registry.go L156-L166](https://github.com/AWSHound/AWSHound/blob/0033783f96c76529e6025de0a65017790218c4ea/internal/build/edges/registry.go#L156-L166)).
- One saved query looks for a shortest path of up to 8 hops and returns 25 results ([saved search](https://github.com/AWSHound/AWSHound/blob/0033783f96c76529e6025de0a65017790218c4ea/saved_searches/iam-shortest-path-to-admin.json)).
- BloodHound shows two numbers per finding: *exposure* (who can reach it) and *impact* (what it could compromise) ([graph view](https://bloodhound.specterops.io/analyze-data/findings/graph-view.md)).
- BloodHound Enterprise rates a finding by the share of users and computers that can abuse it: Critical is 95 to 100 percent, High 80 to 94, Moderate 40 to 79, Low 0 to 39 ([posture](https://bloodhound.specterops.io/analyze-data/findings/posture.md)).
- Reported scale: over 500 accounts, about 160,000 nodes, 10.5 million edges and 15 minutes, with 13 minutes spent building edges ([announcement](https://specterops.io/blog/2026/08/19/awshound-opensource-aws-opengraph-collector/)). Building edges, which is where permissions are evaluated, takes most of the time (my reading). They give no search time.
- Its live test checks 154 of 156 edge kinds ([integration README](https://github.com/AWSHound/AWSHound/blob/0033783f96c76529e6025de0a65017790218c4ea/integration/README.md)).

**Prowler**

- 102 built-in queries, 90 of them escalation techniques credited to pathfinding.cloud ([aws.py](https://github.com/prowler-cloud/prowler/blob/12cff743e8bf779d25098d0263caeccd5f9b6d5a/api/src/backend/api/attack_paths/queries/aws.py); my count).
- Queries match Allow statements. One query's own text says the graph does not keep the trust policy's Effect or Condition, so "Treat each result as a candidate for manual review" ([aws.py L4824](https://github.com/prowler-cloud/prowler/blob/12cff743e8bf779d25098d0263caeccd5f9b6d5a/api/src/backend/api/attack_paths/queries/aws.py#L4824)).
- Only one query follows a variable-length chain, up to 9 AssumeRole hops ([aws.py L33](https://github.com/prowler-cloud/prowler/blob/12cff743e8bf779d25098d0263caeccd5f9b6d5a/api/src/backend/api/attack_paths/queries/aws.py#L33)). Techniques are not chained to each other (my reading).
- Custom query results are cut at 250 nodes by default ([database.py L27](https://github.com/prowler-cloud/prowler/blob/12cff743e8bf779d25098d0263caeccd5f9b6d5a/api/src/backend/api/attack_paths/database.py#L27), [views_helpers.py L259-L262](https://github.com/prowler-cloud/prowler/blob/12cff743e8bf779d25098d0263caeccd5f9b6d5a/api/src/backend/api/attack_paths/views_helpers.py#L259-L262)).
- It adds an Internet node with an edge to each exposed resource ([internet.py](https://github.com/prowler-cloud/prowler/blob/12cff743e8bf779d25098d0263caeccd5f9b6d5a/api/src/backend/tasks/jobs/attack_paths/internet.py)). The paid versions group resources of the same class into one node ([docs](https://github.com/prowler-cloud/prowler/blob/12cff743e8bf779d25098d0263caeccd5f9b6d5a/docs/user-guide/tutorials/prowler-app-attack-paths.mdx)).

**Cartography**

- Each relation is a target type plus a list of permissions, any one of which is enough ([permission_relationships.yaml](https://github.com/cartography-cncf/cartography/blob/5f3d3e6d1db40e9c8c3b9ebf6f15e8f6f78a1c67/cartography/data/permission_relationships.yaml)). Resource policies, boundaries and session policies are not evaluated ([permission_relationships.py](https://github.com/cartography-cncf/cartography/blob/5f3d3e6d1db40e9c8c3b9ebf6f15e8f6f78a1c67/cartography/intel/aws/permission_relationships.py)).
- Conditions on a role's trust policy are copied onto the trust edge, not evaluated ([iam.py L906-L925](https://github.com/cartography-cncf/cartography/blob/5f3d3e6d1db40e9c8c3b9ebf6f15e8f6f78a1c67/cartography/intel/aws/iam.py#L906-L925)).
- Its escalation queries are described as "triage aids, not effective-permission evaluations" ([docs](https://github.com/cartography-cncf/cartography/blob/5f3d3e6d1db40e9c8c3b9ebf6f15e8f6f78a1c67/docs/root/usage/aws-privilege-escalation-queries.md)).

**PMapper (AGPL, described only)**

- An edge means "this user or role can act as that one". For EC2, the same source needs PassRole, an instance profile and RunInstances ([ec2_edges.py](https://github.com/nccgroup/PMapper/blob/91d2e60102bdadf346d77b60d90ddaa4a678f037/principalmapper/graphing/ec2_edges.py)).
- A principal that can rewrite its own permissions is simply labelled admin ([gathering.py L770](https://github.com/nccgroup/PMapper/blob/91d2e60102bdadf346d77b60d90ddaa4a678f037/principalmapper/graphing/gathering.py#L770)). The account change itself is never modelled.
- The search returns one path per reachable node ([query_utils.py L32](https://github.com/nccgroup/PMapper/blob/91d2e60102bdadf346d77b60d90ddaa4a678f037/principalmapper/querying/query_utils.py#L32)). If a step needs MFA, the edge's reason text says so ([autoscaling_edges.py L174](https://github.com/nccgroup/PMapper/blob/91d2e60102bdadf346d77b60d90ddaa4a678f037/principalmapper/graphing/autoscaling_edges.py#L174)).

**awspx (GPL-3.0, described only): the closest existing match to my recommendation**

- It has 21 attack definitions. Each lists the actions needed, the type affected, what it depends on and what it grants ([attacks.py](https://github.com/ReversecLabs/awspx/blob/b5eec7448930e042aeb61723d37cd2f38d7483db/lib/aws/attacks.py); my count).
- Every attack it finds is added to the graph. All definitions then run again, up to 5 rounds by default or until a round finds nothing new ([attacks.py L1224-L1335](https://github.com/ReversecLabs/awspx/blob/b5eec7448930e042aeb61723d37cd2f38d7483db/lib/aws/attacks.py#L1224-L1335)).
- The needed actions can be held by any principal the source can reach. Some supporting checks must be held directly and others may be reached through earlier attacks ([L804-L878](https://github.com/ReversecLabs/awspx/blob/b5eec7448930e042aeb61723d37cd2f38d7483db/lib/aws/attacks.py#L804-L878), [L1013](https://github.com/ReversecLabs/awspx/blob/b5eec7448930e042aeb61723d37cd2f38d7483db/lib/aws/attacks.py#L1013); my reading). That is the "several controlled principals" idea, in code last changed in 2021.
- An attack's weight is the number of commands it takes, and the lightest route to admin is kept ([L920-L932](https://github.com/ReversecLabs/awspx/blob/b5eec7448930e042aeb61723d37cd2f38d7483db/lib/aws/attacks.py#L920-L932); my reading).
- Weak points: it covered only IAM, EC2 and Lambda and ignored Deny when tested in 2021 ([Bishop Fox](https://bishopfox.com/blog/assessing-the-aws-assessment-tools)). It skips conditional actions unless told otherwise ([cli.py L353](https://github.com/ReversecLabs/awspx/blob/b5eec7448930e042aeb61723d37cd2f38d7483db/cli.py#L353)). The last commit is from August 2021.

**TAC (paper, version of 23 July 2026)**

- It also uses a fixed point, over "permission flows" between entities. Its 219 flow templates came from a manual review of more than 14,000 AWS operations ([paper](https://arxiv.org/pdf/2304.14540)).
- It reports finding every escalation in 533 test tasks. The largest real account (251 entities, 27,939 connections) finished within 40 seconds ([paper](https://arxiv.org/pdf/2304.14540)).
- The text never mentions PassRole, Deny, SCPs or permission boundaries (my text search). It gives everything the attacker controls to one "untrusted entity" (my reading), so it cannot say which principal made which call.

### 2.3 What is missing across all of them

| Question | Cleave | AWSHound | Prowler | PMapper | awspx | TAC |
|---|---|---|---|---|---|---|
| Techniques chain together automatically | yes | yes | no | yes | yes | yes |
| Works when two controlled principals each hold one needed permission | no | no | no | no | **yes** | pooled |
| Recalculates permissions after the attacker changes a policy | no, admin shortcut | no, account shortcut | no | no, admin label | partly | yes, in its simpler model |
| Lists exactly which fact is unknown | partly | Allow side only | no | no | no | no |
| Stable path identity | in history only | not found | no | no | no | no |

All cells are my reading of the code or paper.

---

## 3. Which formal model fits AWS

### 3.1 The options are less different than they look

- **Plain graph.** A node is reached if any one incoming edge works. This is "OR" only.
- **AND/OR graph (also called a directed hypergraph).** A step can need several inputs at once.
- **Datalog.** A language for writing "if A and B then C" rules. MulVAL used it for network attack analysis in 2005 ([paper](https://www.usenix.org/legacy/event/sec05/tech/full_papers/ou/ou.pdf)).
- **Growing attacker state to a fixed point.** What a Datalog engine does inside, written by hand.
- **SMT solver.** Answers "is there any request that this policy allows?" It suits one policy, not a whole path.
- **Model checking or planning.** Handles steps that destroy things. Much more expensive.

So the middle three are one idea. The state is the *computation*, Datalog is a *way to write it*, and the AND/OR graph is the *record* it leaves behind.

### 3.2 What theory and measurements say

| Point | Evidence |
|---|---|
| If no rule needs something to be *absent*, a simple fixed point is enough and runs in polynomial time | Proved for administrative role changes, a close cousin of IAM: [Sasturkar et al., Theorem 4](https://www3.cs.stonybrook.edu/~stoller/papers/arbac-analysis-TCS.pdf) |
| With "must be absent" conditions the general problem becomes very hard (PSPACE-complete) | [same paper](https://www3.cs.stonybrook.edu/~stoller/papers/arbac-analysis-TCS.pdf) |
| The AND/OR record stays small, but the number of separate paths can be exponential | [Ou et al. 2006](https://cse.usf.edu/~xou/publications/ccs06.pdf): size grows with the square of the number of machines |
| Datalog was fast enough 20 years ago | MulVAL: 2,000 hosts in 15.8 seconds ([paper](https://www.usenix.org/legacy/event/sec05/tech/full_papers/ou/ou.pdf)) |
| Neither Datalog nor SMT wins everywhere | AWS's network tool: Datalog reached 10,000 instances in most tests, SMT 100,000, but SMT needed almost an hour on a case Datalog solved in 81 seconds ([Tiros](https://cdn.amazon.science/3c/1d/f40c8400440ab085e8bd77b61e45/reachability-analysis-for-aws-based-networks.pdf)) |
| Model checking handles policy changes but is limited in depth | Under 40 seconds for single accounts with 200 to 700 IAM resources, under 9 minutes across accounts; the authors say it is neither complete nor sound ([Shevrin and Margalit 2023](https://www.usenix.org/system/files/usenixsecurity23-shevrin.pdf)) |
| Planning runs out of memory | It needed splitting on real accounts ([CloudLens](https://arxiv.org/html/2402.10985v3)) |
| Plain graph search is not the bottleneck | Main session: 1,000,000 nodes and 2.54 million edges took NetworkX 6.6 s to build and 1.4 s to search from the internet node, using 761 MB. rustworkx took 0.12 s and 0.29 s |

### 3.3 Exactly where a plain graph gives wrong answers

**A. Two permissions on the same principal.** Launching an instance with a role needs `iam:PassRole` and `ec2:RunInstances`. AWS checks that *the caller* has PassRole when it makes the launch call ([AWS docs](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html)). A graph with one edge per permission walks the PassRole edge alone and reports a false path. Composite edges fix this case.

**B. Permissions split over two controlled principals.** `web-role` can attach a policy to `batch-role`. Only `ci-role` can assume `batch-role`. An attacker holding both wins. A composite edge checked on one principal finds nothing. The catalogue has the same blind spot: technique `iam-014` says "The starting principal must have both permissions" ([iam-014.yaml L28](https://github.com/DataDog/pathfinding.cloud/blob/f1155e64c81dda60a3f5f3c0aac1e41633a30cd6/data/paths/aws/iam/iam-014.yaml#L28)).

A and B pull in opposite directions. PassRole and RunInstances belong to one request and can never be split. AttachRolePolicy and AssumeRole are two requests and can be. **The rule must say which conditions share a caller.**

**C. A step that changes the account.** After a policy is attached, the role's permissions are different, so edges computed before the search are out of date. A role the attacker creates is not in the graph at all. Tools hide this behind an "admin" shortcut, which is wrong when a permission boundary, an SCP or an explicit Deny still limits the role.

**D. Cycles.** If two roles can assume each other, listing all simple paths can explode and a hop limit cuts off long real paths. A fixed point visits each fact once. In an AND/OR graph you also need a rule that a fact cannot be used to prove itself. Simply removing "back edges" is not correct ([Ou et al. 2006, section 4.1](https://cse.usf.edu/~xou/publications/ccs06.pdf)).

**E. Foothold assumptions.** Reaching port 443 on a server is not the same as running code on it. A plain edge hides that gap. It has to be its own step with a named assumption.

### 3.4 Recommendation (design)

**Version 1: a growing attacker state in plain Python, with small rules and a full record of what fired.**

1. **Facts** are short statements: `can_reach(web-01, 443)`, `runs_code_on(web-01)`, `controls(web-role)`, `can_read(bucket)`.
2. **One rule per API call.** Do not write multi-step techniques as one rule. Chaining happens by itself, and split permissions work with no extra code.
3. **Name the caller.** Use one variable when AWS checks permissions in one request, and different variables when they are separate calls:

```yaml
rule: IAM-ATTACH-ROLE-POLICY
needs:  [controls(X), allowed(X, iam:AttachRolePolicy, R)]
gives:  [policy_attached(R)]          # recorded as a change to the account

rule: STS-ASSUME-ROLE
needs:  [controls(Y), allowed(Y, sts:AssumeRole, R), trusts(R, Y)]
gives:  [controls(R)]                 # Y may be a different principal from X
                                      # simplified: the IAM rules decide which side must allow

rule: EC2-LAUNCH-WITH-ROLE
needs:  [controls(X), allowed(X, iam:PassRole, R), allowed(X, ec2:RunInstances),
         trusts(R, ec2.amazonaws.com), instance_profile(P, R)]
gives:  [controls(R)]                 # same X everywhere: one request
                                      # the attacker supplies the start-up script
```

4. **Keep account changes in an overlay.** When a rule attaches a policy, re-evaluate that role with the change. Boundaries, SCPs and Denies still apply.
5. **Run it twice.** The strict run uses only facts known to be true and gives **Confirmed** paths. The generous run also accepts unknowns and gives **Possible** paths, each listing what is unknown. AWSHound's four separate facts (section 2.2) are a good way to store what both runs need.
6. **Denied beats unknown.** Use three values: false AND unknown = false. Evaluate every condition before deciding. The main session's lab check hit exactly this bug: two independent versions compared over 1,024 setting combinations disagreed on 2, because "unknown" had hidden a definite "denied".
7. **Mark steps that destroy something.** Examples: stopping an instance you are using, or deleting an access key to make room for a new one. Replay the finished path in order. If the replay fails, try the next proof.

**Why not a plain graph with composite edges?** It is a fair first step, and Cleave and AWSHound show it works. It fails on B and C, and every new combination needs another hand-made edge. The fixed point is not much more code: in my toy script it took 28 lines, against 21 for the composite version.

**Is it safe to assume the attacker never loses anything?** Mostly. Ou et al. argue that attacks which do lose something can usually still be modelled this way ([2006](https://cse.usf.edu/~xou/publications/ccs06.pdf)). Shevrin and Margalit point out that it cannot be assumed in general, because an attached policy may contain a Deny ([2023, section 5.1](https://www.usenix.org/system/files/usenixsecurity23-shevrin.pdf)). Step 7 covers the gap.

**Upgrade path**

| When | Move to |
|---|---|
| Rules and facts outgrow Python loops | A Datalog engine that keeps proofs. [Soufflé](https://souffle-lang.github.io/provenance) can return the shallowest proof tree for any fact |
| Conditions need real reasoning ("can any request satisfy this?") | An SMT solver, inside the permission evaluator only |
| Paths depend on destructive steps in a certain order | Model checking on the small piece of the account around that path |

### 3.5 Worked example

Made-up account `111122223333`.

- `web-01` is public on port 443 and uses `web-role`.
- `web-role` may attach policies to `batch-role`, and may send commands to `ci-01`.
- `ci-01` uses `ci-role`. Only `ci-role` may assume `batch-role`.
- Nobody can read `customer-data` today.

| Step | Rule | Needs | Attacker gains |
|---|---|---|---|
| S1 | Network reach | port 443 open to the internet | `can_reach(web-01)` |
| S2 | Foothold (assumed) | S1, assumption A1 | `runs_code_on(web-01)` |
| S3 | Instance role credentials | S2 | `controls(web-role)` |
| S4 | SSM SendCommand | S3 | `runs_code_on(ci-01)` |
| S5 | Instance role credentials | S4 | `controls(ci-role)` |
| S6 | Attach role policy | S3 | `policy_attached(batch-role)` |
| S7 | Assume role | S5 | `controls(batch-role)` |
| S8 | Read bucket | **S6 and S7** | `can_read(customer-data)` |

S8 is the AND step. Its two inputs come from two different roles.

**I ran this as code.** The script turns 11 settings on and off (open port, Deny, boundary, who holds which permission, a cycle) and tries all 2,048 combinations. It compares four models with a separate brute-force simulation that tries every order of API calls. The plain graph includes the common shortcut "can change this role, so treat it as admin".

| Model | False paths | Missed paths (of 316 real ones) |
|---|---|---|
| Plain graph, one edge per permission | 324 | 0 |
| Composite edges, checked on one principal | 0 | 12 |
| Fixed point that ignores who makes the call | 72 | 0 |
| **Fixed point that names the caller** | **0** | **0** |

In all 12 missed cases, `web-role` attaches the policy and `ci-role` assumes the role. That is the split-permission case B from 3.3.

The named cases show where each model breaks:

| Case | Truth | Plain | Composite | Fixed point, caller named |
|---|---|---|---|---|
| Base case: two roles share the attack | path | path | **missed** | path |
| Attacker cannot reach `ci-01` | none | **false path** | none | none |
| `batch-role` has a boundary that blocks S3 | none | **false path** | none | none |
| PassRole on one role, RunInstances on another | none | **false path** | none | none |
| Base case plus two roles that can assume each other (cycle) | path | path | **missed** (same reason as row 1) | path |

**Unknown settings.** I also set six of the switches to yes, no or unknown (729 combinations). The two-run method matched the exact answer every time. The lazy rule "anything unknown means Possible" was wrong 500 times.

**What this does and does not show.** It is a toy account, and I wrote both the models and the simulation. The counts say *which kinds* of mistake each model makes. They do not say how often those mistakes happen in real accounts. The two-run method was exact here because each setting only ever helps or only ever hurts the attacker. If one unknown does both, the method can answer Possible where the truth is definite. I tested two such cases and both erred that way. It cannot give a false Confirmed or a false "no path", as long as the rules and the collected data are right.

---

## 4. The path object

### 4.1 Design rules (design)

- **Steps form a proof, not only a line.** Each step lists the earlier steps it used in `inputs`. Most steps have one. An AND step has two or more.
- **Unknown and assumed are different.** *Unknown* means the scanner could not read a setting. *Assumed* means no AWS setting can answer it, for example whether the web app has a bug. Unknowns make a path Possible. Assumptions are always printed next to the status.
- **Evidence points at the raw response.** Store the API call, the saved file, its hash and a pointer to the exact field. List positions can change between scans, so also store the resource ID.
- **Technique IDs need a version.** The catalogue once reused an ID: `ec2-003` used to mean something else ([retired-paths.yaml](https://github.com/DataDog/pathfinding.cloud/blob/f1155e64c81dda60a3f5f3c0aac1e41633a30cd6/data/retired-paths.yaml)). Store the catalogue commit next to the ID.
- **Severity and status stay separate.** An unknown must not quietly lower a critical path.

### 4.2 Stable identity (design)

- **`pair_key`** = hash of entry type and target. It answers "can this target still be reached at all?", even when the route changes.
- **`path_key`** = hash of entry type, the ordered list of (rule, stable object name), and target. Where a proof branches, sort the steps by dependency and then by name, so the order is always the same.

- **Stable object name:** use the Auto Scaling group or launch template before the instance ID, because instance IDs change on every replacement.
- **Leave out:** rank, severity, status, timestamps, evidence and catalogue version. Those can change while the path stays the same.
- **`variant_key`** also covers the exact instances and policy statements. Same `path_key` with a new `variant_key` means "same path, details changed".
- **States between scans:** new, still open, changed, fixed, not checked this time, and newly checkable (because a rule was added). Cleave already separates new from newly checked ([history.py](https://github.com/Piyush-4007/Cleave/blob/1fbb5ab27da7e8349f1ff672a129e07783c3c672/backend/cleave/history.py)). A failed API call must never look like a fix.

### 4.3 Example

This one uses the shape of the project's own lab: internet to EC2 to role to S3. All names are invented.

```json
{
  "schema_version": "1.0",
  "pair_key": "pr_4f8051da2fd7",
  "path_key": "ap_59038a01b23c",
  "variant_key": "v_23ed88b3518f",
  "title": "Internet -> web-01 (tcp/443) -> web-role -> customer-exports",
  "scan": {
    "id": "2026-12-24T18:05:11Z/111122223333", "account": "111122223333", "regions": ["us-east-1"],
    "ruleset": "0.3.0", "catalogue": { "name": "pathfinding.cloud", "commit": "f1155e6" }
  },
  "entry": { "type": "internet", "source": "0.0.0.0/0" },
  "target": { "type": "data.read", "arn": "arn:aws:s3:::customer-exports", "tier": "high", "why": "tag data-class=sensitive" },
  "status": "possible",
  "severity": {
    "level": "HIGH", "likelihood": "moderate", "impact": "high",
    "reasons": ["Reachable from the internet, foothold assumed", "Target is tagged sensitive"]
  },
  "steps": [
    { "id": "S1", "rule": "NET-REACH", "technique": null, "actor": "internet", "inputs": [],
      "stable_object": "asg/web-asg", "object": "i-0a1b2c3d4e5f60718", "gains": "can_reach(web-01, tcp/443)",
      "preconditions": [
        { "check": "instance has a public address", "status": "met", "evidence": ["E1"] },
        { "check": "security group allows tcp/443 from anywhere", "status": "met", "evidence": ["E2"] },
        { "check": "subnet routes to an internet gateway", "status": "met", "evidence": ["E3"] },
        { "check": "network ACL allows traffic both ways", "status": "met", "evidence": ["E4"] } ] },
    { "id": "S2", "rule": "EC2-FOOTHOLD", "technique": null, "actor": "attacker", "inputs": ["S1"],
      "stable_object": "asg/web-asg", "object": "i-0a1b2c3d4e5f60718", "gains": "runs_code_on(web-01)",
      "assumptions": ["A1"], "preconditions": [] },
    { "id": "S3", "rule": "EC2-ROLE-CREDENTIALS", "technique": null, "actor": "attacker", "inputs": ["S2"],
      "stable_object": "role/web-role", "object": "arn:aws:iam::111122223333:role/web-role", "gains": "controls(web-role)",
      "preconditions": [
        { "check": "instance profile contains web-role", "status": "met", "evidence": ["E1", "E5"] },
        { "check": "instance metadata service is enabled", "status": "met", "evidence": ["E1"] } ] },
    { "id": "S4", "rule": "S3-READ", "technique": null, "actor": "web-role", "inputs": ["S3"],
      "stable_object": "s3/customer-exports", "object": "arn:aws:s3:::customer-exports", "gains": "can_read(customer-exports)",
      "preconditions": [
        { "check": "identity policy allows s3:GetObject", "status": "met", "evidence": ["E5"] },
        { "check": "role has no permissions boundary", "status": "met", "evidence": ["E5"] },
        { "check": "bucket policy has no matching Deny", "status": "met", "evidence": ["E6"] },
        { "check": "bucket default encryption needs no KMS permission", "status": "met", "evidence": ["E7"] },
        { "check": "no organisation policy blocks the call", "status": "unknown", "unknown": "U1" } ] }
  ],
  "changes_account": false,
  "assumptions": [
    { "id": "A1", "text": "The attacker finds a working flaw or login on the service behind port 443" } ],
  "unknowns": [
    { "id": "U1", "text": "Organisation policies could not be read", "cause": "AccessDenied on organizations:ListPolicies",
      "scope": "whole account", "settle_by": "Collect once with read access in the management account" } ],
  "evidence": {
    "E1": { "api": "ec2:DescribeInstances", "file": "raw/us-east-1/ec2-instances.json", "pointer": "/Reservations/0/Instances/0", "resource": "i-0a1b2c3d4e5f60718", "sha256": "9f2c41..." },
    "E2": { "api": "ec2:DescribeSecurityGroups", "file": "raw/us-east-1/ec2-security-groups.json", "pointer": "/SecurityGroups/2/IpPermissions/0", "resource": "sg-0c9d8e7f6a5b41230", "sha256": "41b7e0..." },
    "E3": { "api": "ec2:DescribeRouteTables", "file": "raw/us-east-1/ec2-route-tables.json", "pointer": "/RouteTables/1/Routes/1", "resource": "rtb-07f6e5d4c3b2a1908", "sha256": "c5d812..." },
    "E4": { "api": "ec2:DescribeNetworkAcls", "file": "raw/us-east-1/ec2-network-acls.json", "pointer": "/NetworkAcls/0/Entries", "resource": "acl-0b1c2d3e4f5a69788", "sha256": "7a90fe..." },
    "E5": { "api": "iam:GetAccountAuthorizationDetails", "file": "raw/global/iam-details.json", "pointer": "/RoleDetailList/14", "resource": "arn:aws:iam::111122223333:role/web-role", "sha256": "e83a55..." },
    "E6": { "api": "s3:GetBucketPolicy", "file": "raw/global/s3-policy-customer-exports.json", "pointer": "/error", "resource": "arn:aws:s3:::customer-exports", "sha256": "02dd6b...", "note": "NoSuchBucketPolicy: read worked, no policy exists" },
    "E7": { "api": "s3:GetBucketEncryption", "file": "raw/global/s3-encryption-customer-exports.json", "pointer": "/ServerSideEncryptionConfiguration/Rules/0", "resource": "arn:aws:s3:::customer-exports", "sha256": "b1f4c7..." }
  },
  "fix_candidates": [
    { "id": "F1", "breaks": "S4", "change": "Remove s3:GetObject on customer-exports from web-role", "verified_by_rerun": true, "other_paths_closed": 3, "may_break": "The export page, if it still reads this bucket" },
    { "id": "F2", "breaks": "S1", "change": "Allow tcp/443 only from the load balancer", "verified_by_rerun": true, "other_paths_closed": 1, "may_break": "Clients that connect directly" } ],
  "group": { "stable_object": "asg/web-asg", "size": 100, "members": "groups/web-asg.json" },
  "history": { "first_seen": "2026-12-10T09:12:44Z", "last_seen": "2026-12-24T18:05:11Z", "state": "still_open" }
}
```

The AND step from the worked example would look like this:

```json
{ "id": "S8", "rule": "S3-READ", "actor": "batch-role",
  "inputs": ["S6", "S7"],
  "gains": "can_read(customer-data)",
  "note": "S6 was done by web-role, S7 by ci-role" }
```

---

## 5. Search, grouping and choke points

### 5.1 Which method for which question

| Question | Method | Cost | Use |
|---|---|---|---|
| What can the attacker reach? | Forward fixed point from all entries | Linear in the total size of the rule instances, because each input is ticked off once (textbook), plus re-checking any role whose policy changed | Always, first |
| What matters for this target? | Walk backward over the recorded rule firings | Linear | Always, second |
| What is the best explanation? | Cheapest proof per target | Near-linear (textbook) | Always |
| Show me a few alternatives | k-best proofs, computed lazily | `E + D·k·log k`, where E is edges and D is the size of the longest proof ([Huang and Chiang 2005](https://www3.nd.edu/~dchiang/papers/huang-iwpt05-corrected.pdf)) | k = 3 |
| Same, on a plain graph | Yen's algorithm | `K·N³` ([NetworkX docs](https://networkx.org/documentation/stable/reference/algorithms/generated/networkx.algorithms.simple_paths.shortest_simple_paths.html)) | Only if you stay with a plain graph |
| List every path | Do not | Up to `n!` paths ([NetworkX docs](https://networkx.org/documentation/stable/reference/algorithms/generated/networkx.algorithms.simple_paths.all_simple_paths.html)) | Never |

The Huang and Chiang bound is proved for graphs without cycles. They say the second phase "should" also work with cycles when weights are bounded. Taking proofs in the order facts were first reached avoids cycles anyway (design).

**Limits belong on the display, never on reachability.** Decide whether a target is reachable with no hop limit, then show the best three proofs and say how many were hidden. Do not compare two shortened lists to decide what is new. Cleave's code explains why that goes wrong ([diff.py](https://github.com/Piyush-4007/Cleave/blob/1fbb5ab27da7e8349f1ff672a129e07783c3c672/backend/cleave/gate/diff.py)).

### 5.2 Grouping: 100 equal instances, one path (design)

1. For each resource, collect every property that any rule reads: role, open ports, subnet routing, metadata settings, tags that mark importance.
2. Replace the resource's own ID with a blank.
3. Resources with the same result are interchangeable. Keep one and store the group size and member list.

This is exact, not a guess, as long as step 1 covers everything the rules read. A new rule that reads a new property must update the grouping. Do it before the search, because it also shrinks the work.

### 5.3 Choke points and cuts

| Question | Plain graph | With AND steps |
|---|---|---|
| Is there one thing every path needs? | *Dominators*. NetworkX computes them directly ([docs](https://networkx.org/documentation/stable/reference/algorithms/generated/networkx.algorithms.dominance.immediate_dominators.html)); close to linear (textbook) | *Deletion test*: remove one fact, run again, see if the target is still reachable (design) |
| What is the smallest set of fixes? | *Minimum cut*, polynomial time (textbook) | *Hitting set*, NP-hard (textbook). Choose greedily, then run again to check (design) |

- **A shortcut that keeps the deletion test cheap (design):** anything needed by *every* proof is also in the *best* proof. So only the facts in one proof need testing, usually fewer than ten.
- **Always prove the fix by re-running** on a changed copy of the data, as Cleave does ([verify.py](https://github.com/Piyush-4007/Cleave/blob/1fbb5ab27da7e8349f1ff672a129e07783c3c672/backend/cleave/remediation/verify.py)).

---

## 6. Ranking

### 6.1 What exists

- **AWS Security Hub.** Likelihood comes from awareness, ease of discovery, ease of exploit and likelihood of exploit. Impact comes from what the attacker could then do and how important the resource is. Likelihood sets the base and impact moves it one level up or down ([AWS docs](https://docs.aws.amazon.com/securityhub/latest/userguide/exposure-findings-severity.html)).

| Likelihood | Low impact | Medium impact | High impact |
|---|---|---|---|
| Very high | High | Critical | Critical |
| High | Medium | High | Critical |
| Moderate | Low | Medium | High |
| Low | Informational | Low | Medium |

- **Bayesian attack graphs** give each step a probability and combine them ([Poolsappasit et al. 2012](https://doi.org/10.1109/tdsc.2011.34), not opened). They need a probability for every step. I found no public source of such numbers for IAM misconfigurations. The exact calculation has also been shown to be #P-complete ([Roy and Dasgupta 2025](https://doi.org/10.1109/milcom64451.2025.11310281), title only).
- **EPSS** estimates the chance that a known software flaw (CVE) is exploited in the next 30 days. FIRST says it "is not a complete risk score" ([FAQ](https://www.first.org/epss/faq)). It has nothing to say about a role with too many permissions.
- **CISA KEV** lists flaws already exploited, roughly 0.5 percent of published CVEs. FIRST says KEV should take precedence when a flaw is listed ([FAQ](https://www.first.org/epss/faq)).
- **AWS's incident team** publishes a Threat Technique Catalog for AWS, built from the incidents it handles ([talk abstract, June 2026](https://pretalx.com/fwd-cloudsec-2026/talk/YHBEPL/); I did not open the catalogue itself).

### 6.2 What is known to work

- For CVEs, prediction clearly beats older methods: EPSS version 3 scored 0.779 against 0.429 for the version before, on a precision and recall measure ([paper](https://arxiv.org/pdf/2302.14172)).
- For attack graphs, the one field test I found went badly (see section 1).
- For entry points, the numbers move fast and depend on who counts. In Google Cloud incidents, software exploits were the way in for 44.5 percent in the second half of 2025, and weak or missing credentials for 27.2 percent. Six months earlier, credentials were at 47.1 percent and software exploits at 2.9. The same report says identity problems opened the door in 83 percent of the cloud and SaaS incidents that Mandiant handled ([Google, H1 2026 report](https://cloud.google.com/security/report/resources/cloud-threat-horizons-report-h1-2026?hl=en)). This is not AWS data.
- For ranking whole cloud paths I found no validation at all. The nearest is Shevrin and Margalit: about half of their findings were judged worth fixing, and one policy change usually fixed most paths to a target ([2023](https://www.usenix.org/system/files/usenixsecurity23-shevrin.pdf)).

### 6.3 Recommendation (design)

Use the AWS table above with two inputs a person can check, and print the reasons. No decimal score.

| Likelihood | When |
|---|---|
| Very high | Open to anyone with no exploit needed, or an internet-facing flaw listed in KEV |
| High | Internet-facing flaw with a high EPSS score, or an outside account trusted without limits |
| Moderate | Internet-reachable service, foothold assumed, no known flaw. Or an identity with long-lived access keys, assumed stolen |
| Low | Starts from an internal role with only short-lived credentials |

| Impact | When |
|---|---|
| High | Account admin, broad IAM control, or data tagged sensitive or production |
| Medium | Private data without a tag, or a stronger role |
| Low | Anything else |

Stolen long-lived keys sit at Moderate, not Low, because the figures in 6.2 show credentials are still a main way in.

Then sort inside each level by: Confirmed before Possible, fewer assumptions, more targets broken by one fix, fewer steps. Order the output by *fix*, not only by path, because one fix often closes many paths. If a technique is in AWS's incident catalogue, show a plain "seen in real incidents" label. Do not turn it into a number.

---

## 7. Measuring accuracy

### 7.1 What to count

| Unit | Good for | Weak point |
|---|---|---|
| Hop or fact | Finding which rule is wrong | Every hop can be right and the chain still wrong |
| **Reachable pair (entry, target)** | **Main score** | Does not show why |
| Path | Checking that the explanation is valid | The count depends on k, hop limits and grouping |

Use the pair as the headline number. Then check separately that each printed path is valid step by step.

### 7.2 Scoring when "unknown" is a fair answer (design)

The answer key needs three values as well: *path*, *no path*, and *cannot be decided from this data*.

| Tool says | Truth: path | Truth: no path | Truth: undecidable |
|---|---|---|---|
| Confirmed | correct | **false alarm** | overclaim |
| Possible | partly right | soft false alarm | correct |
| No path | **silent miss** | correct | overclaim |

Report these numbers side by side:

- **Confirmed precision:** of the Confirmed answers, how many are real.
- **Recall:** of the real paths, how many were Confirmed or Possible. Give Confirmed-only recall next to it.
- **Silent miss rate:** real paths reported as "no path". This is the most dangerous error.
- **Unknown rate:** how often the tool said Possible, and how often that was justified. Without this, a tool can hide behind "unknown".

There is a precedent. The software-verification competition SV-COMP gives 0 for unknown, +2 or +1 for a correct answer, −16 for a false alarm and −32 for wrongly saying "safe" ([rules](https://sv-comp.sosy-lab.org/2026/rules.php)).

### 7.3 Near-miss twins

For every real path, make a twin with **exactly one** precondition broken: remove PassRole, add a Deny, change the trusted service, add a boundary, or close the port. The right answer flips to "no path". Give credit only when both twins are right. A tool that always shouts gets full recall and zero on twins (design).

A real example of why this matters: in an April 2026 comparison, one tool first scored 36 of 57. The author then noticed that every role name simply appeared in its output. The corrected score was 4 of 57 ([caveats section](https://haitmg.pl/blog/aws-iam-privesc-scanners-benchmark/)). Twins catch that automatically.

People already do parts of this:

- IAM Vulnerable has 4 should-detect and 5 should-not-detect cases ([folder](https://github.com/BishopFox/iam-vulnerable/tree/0f298666f9b7cfa01488b86912afdb211773188a/modules/free-resources/tool-testing)).
- pathfinding-labs requires at least one negative control in every tool-testing lab ([schema L305](https://github.com/DataDog/pathfinding-labs/blob/7c43b5f1ba02a2aaf33d7b2b96cac9bed368859a/.claude/scenario-readme-schema.md#L305)).
- Cleave's merge gate has 15 dangerous and 15 look-alike safe changes ([benchmark folder](https://github.com/Piyush-4007/Cleave/tree/1fbb5ab27da7e8349f1ff672a129e07783c3c672/backend/cleave/benchmark)).

**A second check that costs little:** write the same small check twice, independently, and compare every combination of settings. The main session did this over 1,024 combinations and found a real bug.

### 7.4 Public environments with expected answers

| Source | Size | Expected answers | Gaps |
|---|---|---|---|
| [pathfinding-labs, tool-testing](https://github.com/DataDog/pathfinding-labs/tree/7c43b5f1ba02a2aaf33d7b2b96cac9bed368859a/modules/scenarios/aws/tool-testing) | 11 labs, 8 with answer tables, 18 cases (my count) | "Must include" and "Must not include" tables | Answers live in README text; IAM and S3 only |
| [pathfinding-labs, rest](https://github.com/DataDog/pathfinding-labs/tree/7c43b5f1ba02a2aaf33d7b2b96cac9bed368859a/modules/scenarios/aws) | 132 more AWS labs (my count) | One known path each, with a demo script | Almost all positive. Of all 143 labs, 139 start from an IAM identity, 3 from a public Lambda URL and 1 from a GitHub workflow. None starts from the internet into EC2 (my count) |
| [IAM Vulnerable](https://github.com/BishopFox/iam-vulnerable/tree/0f298666f9b7cfa01488b86912afdb211773188a/modules/free-resources) | 31 techniques plus 9 test cases | In names and comments | No machine-readable key |
| [CloudGoat](https://github.com/RhinoSecurityLabs/cloudgoat/tree/8b0895b6e849f9c6cd8fa30e885bc81927b1d5cc/cloudgoat/scenarios/aws) | Scenarios with a start and a goal | Walkthrough text | No negatives in the two I read |
| [IAMPERE data](https://github.com/githubhuyang/iampere/tree/442ce1b8fede3ea12d89602c5577ac97af060866/data) | Zipped test and training sets | Synthetic escalation graphs | Abstract graphs, not AWS JSON |

**A warning from the main session's check:** 0 of the 93 AWS paths in pathfinding.cloud match the role in the project's main lab, whose real path is internet to EC2 to role to S3. The catalogue covers one principal taking over another. It does not cover network entry or reading data. So "percent of the catalogue detected" is not recall, and the first rules to write are not in the catalogue.

### 7.5 Is there already a benchmark?

I found no public benchmark that has negatives, network entry and scoring for unknown. **Coverage scoreboards exist. False-alarm scoreboards do not.** The nearest are:

- **Bishop Fox, September 2021.** Four tools on 31 techniques: PMapper 22, Pacu 21, Cloudsplaining 19, awspx 14. None handled conditions ([article](https://bishopfox.com/blog/assessing-the-aws-assessment-tools)). Basic cases only.
- **pathfinding.cloud, December 2025.** 27 of its 65 paths (42 percent) were not detected by any open-source tool they evaluated ([article](https://securitylabs.datadoghq.com/articles/introducing-pathfinding.cloud/)). Coverage only.
- **Blog by a scanner author, April 2026.** Five scanners on 57 paths deployed in a fresh AWS account: cloud-audit 53, Prowler 37, Cloudsplaining 20, PMapper 19, CloudFox 4. On the 32 paths from IAM Vulnerable alone, Prowler led with 31. The author maintains cloud-audit, the top scorer, and says openly that 25 of the 57 paths come from its own catalogue ([article](https://haitmg.pl/blog/aws-iam-privesc-scanners-benchmark/)). It has no safe look-alikes (my reading).
- **TAC-Bench, 2026.** 2,500 generated tasks, checked by hand ([paper](https://arxiv.org/pdf/2304.14540)). Every task contains a real escalation, so false alarms cannot be measured. The paper states that all tools have 100 percent precision "by construction". In 2021 Bishop Fox found that two of those tools, Cloudsplaining and Pacu, did not check resource limits or which service a role trusts ([article](https://bishopfox.com/blog/assessing-the-aws-assessment-tools)). So that assumption needs testing. I found no download link.
- **Cleave.** Tested by its own author on its own planted cases ([evaluation notes](https://github.com/Piyush-4007/Cleave/blob/1fbb5ab27da7e8349f1ff672a129e07783c3c672/eval/PHASE10_BENCHMARK.md)).

### 7.6 What a believable scoreboard contains (design)

1. Test cases published with answers, each proven in a real sandbox account, with the date.
2. Twins for every positive case, plus cases whose right answer is "undecidable".
3. Tool version, settings, and what each tool claims to cover.
4. The raw table from 7.2, not only one number.
5. Separate results for entry, IAM, account-changing, multi-principal and data steps.
6. Some cases kept back until the rules are frozen.
7. Honest error bars. Zero mistakes in 18 cases still allows a true error rate of about 15 percent (95 percent confidence, my arithmetic). Claiming under 1 percent needs about 300 clean cases.

---

## 8. Open problems

### 8.1 Solved: just read it

| Topic | Read |
|---|---|
| Searching and shortest paths | [NetworkX docs](https://networkx.org/documentation/stable/reference/algorithms/generated/networkx.algorithms.simple_paths.shortest_simple_paths.html) |
| Rules with AND, and why the record stays small | [MulVAL 2005](https://www.usenix.org/legacy/event/sec05/tech/full_papers/ou/ou.pdf), [Ou et al. 2006](https://cse.usf.edu/~xou/publications/ccs06.pdf) |
| When a fixed point is enough | [Sasturkar et al.](https://www3.cs.stonybrook.edu/~stoller/papers/arbac-analysis-TCS.pdf) |
| Best few proofs | [Huang and Chiang 2005](https://www3.nd.edu/~dchiang/papers/huang-iwpt05-corrected.pdf) |
| Walkable and evidence-only edges | [BloodHound docs](https://bloodhound.specterops.io/resources/edges/traversable-edges) |
| Severity table | [AWS Security Hub](https://docs.aws.amazon.com/securityhub/latest/userguide/exposure-findings-severity.html) |

### 8.2 Scattered: must be gathered and encoded

| Topic | Where the pieces are |
|---|---|
| Preconditions for the 93 AWS techniques | [pathfinding.cloud](https://github.com/DataDog/pathfinding.cloud/tree/f1155e64c81dda60a3f5f3c0aac1e41633a30cd6/data/paths/aws): 420 written sentences, 194 distinct (my count) |
| Techniques the catalogue lacks | `iam:SetDefaultPolicyVersion` and boundary removal are in [iam-dataset's tags](https://raw.githubusercontent.com/iann0036/iam-dataset/main/aws/tags.json) but in no catalogue entry (my check) |
| Paths across accounts | [AWSHound](https://github.com/AWSHound/AWSHound/blob/0033783f96c76529e6025de0a65017790218c4ea/README.md) handles whole organisations. What remains looks to me like data access and engineering, not research |
| Entry and data rules (internet, instance credentials, S3) | Partly in Cleave and Prowler. Not in the catalogue |

### 8.3 Open research

**1. Preconditions as checkable rules, tested on twins. Worth doing: yes, first.**

- *Why hard:* the written conditions are incomplete, and that only shows when someone runs the attack. Datadog's own lab notes record labs that failed because a service-linked role was missing, and one that was dropped because the service needed a long, partly undocumented set of permissions ([RESEARCH_INTEGRATION.md](https://github.com/DataDog/pathfinding-labs/blob/7c43b5f1ba02a2aaf33d7b2b96cac9bed368859a/RESEARCH_INTEGRATION.md)).
- *Best existing work:* pathfinding.cloud, and pathfinding-labs, which has typed preconditions since May 2026 but still describes them in prose ([SCHEMA.md L66](https://github.com/DataDog/pathfinding-labs/blob/7c43b5f1ba02a2aaf33d7b2b96cac9bed368859a/SCHEMA.md#L66)). Datadog's exploitation tool from October 2026 also stores them as plain text ([pathinfo.go L51](https://github.com/DataDog/pathrunner/blob/70f5ea686bc7784734a1342b8cb587493b0a1562/pkg/modules/pathinfo.go#L51)).
- *Two people could:* encode the 20 to 30 techniques that touch EC2 and IAM, each with a twin per precondition, checked offline against saved JSON.
- *Publishable result:* an open test set plus a scoreboard of four or five tools, showing which preconditions they ignore.

**2. Completeness: which permissions give new access. Worth doing: yes, second.**

- *Why hard:* the AWS reference lists 24,066 actions in 477 service files. 938 operations check `iam:PassRole`, across 184 services. The catalogue's PassRole techniques cover 23 services (my counts from AWS's [service reference](https://servicereference.us-east-1.amazonaws.com/), downloaded 2026-12-24). Most of the 938 will not give an attacker code or credentials, but someone has to check.
- *Best existing work:* TAC's 219 templates, reviewed by hand, for which I found no public list ([paper](https://arxiv.org/pdf/2304.14540)). Datadog's workflow, where AI suggests and a real lab confirms, found "over a dozen" new paths ([talk, June 2026](https://pretalx.com/fwd-cloudsec-2026/talk/Q9NXBS/)).
- *Check first:* an older article on auditing PassRole is cited in IAM Vulnerable's [README](https://github.com/BishopFox/iam-vulnerable/blob/0f298666f9b7cfa01488b86912afdb211773188a/README.md#L263). Its address now lands on a product page, so I could not see whether it already holds such a list. Find an archived copy before calling this new.
- *Two people could:* sort the 938 operations into four groups: attacker runs code as the role, attacker gets its credentials, attacker only steers what the service does with it, or no gain. Then confirm a sample in a sandbox.
- *Publishable result:* the sorted list as open data, with the share that no catalogue covers.

**3. Attackers who hold several principals. Worth doing: small add-on to 1.**

- *Where it stands:* the theory is old. ARBAC analysis already asks what a *group* of administrators can do ([Sasturkar et al.](https://www3.cs.stonybrook.edu/~stoller/papers/arbac-analysis-TCS.pdf)), and Shevrin and Margalit keep a list of compromised principals ([2023](https://www.usenix.org/system/files/usenixsecurity23-shevrin.pdf)). What is missing is whether it matters in real accounts.
- *Two people could:* include split cases in the benchmark. The model in 3.4 supports them at no extra cost.
- *Publishable result:* how many catalogue techniques can be split, and which tools miss them.

**4. Unknowns along a chain. Interesting, third choice.**

- *Why hard:* keeping three values is easy. Deciding which unknown to resolve first is not.
- *Best existing work:* TAC's greybox mode trains a model to ask the owner the most useful question ([paper](https://arxiv.org/pdf/2304.14540)). AWS's own simulator lists the condition keys it was not given ([API docs](https://docs.aws.amazon.com/IAM/latest/APIReference/API_EvaluationResult.html)).
- *Two people could:* ask the one question that settles the most paths, and compare with random order.

**5. Smallest safe fix. Partly solved, not first.**

- *Best existing work:* IAMPERE turns it into an optimisation problem. It repaired 57.6 percent of 1,000 synthetic cases within 10 minutes each. One of its two real cases used the full 2-hour limit ([paper](https://par.nsf.gov/servlets/purl/10573240)).
- *Still open:* "safe". Small does not mean nothing breaks. That needs usage data.

**6. Ranking. Open, but skip.** There is no public answer key, and building one needs incident data or many experts.

**7. Foothold likelihood. Open, but skip.** AWS settings cannot tell you whether a web app has a bug. Use EPSS and KEV for known flaws and label the rest as assumed.

**8. Keeping rules current. Mostly engineering.** AWS's reference files carry a "modified" time for each service ([index](https://servicereference.us-east-1.amazonaws.com/)). A weekly comparison can list new PassRole operations. It pairs well with item 2.

### 8.4 My honest view

| Rank | Problem | Why |
|---|---|---|
| 1 | Checkable preconditions with near-miss twins | Fits two people, teaches the most AWS, and targets the kind of error blamed for MulVAL's poor field test: wrong facts, wrongly read |
| 2 | Sorting the 938 PassRole operations | Clear finish line and public data. Check the older article first |
| 3 | Several controlled principals | Nearly free once the model exists |

Do not start with ranking, foothold likelihood or a smallest-fix solver.

---

## 9. What I could not verify

- **No behaviour was tested.** Everything about tools comes from reading code. Items marked "my reading" could be wrong in edge cases.
- **My searches are not exhaustive.** "I found none" is not proof that none exists.
- **An older article on auditing PassRole** no longer opens at its published address. It may overlap with open problem 2.
- **Google's figures** come from Google Cloud and from Mandiant's cases, not from AWS. A newer edition may exist; the address I guessed for it returned 404.
- **The worked example is a toy.** I wrote both sides of the comparison, so it shares my understanding of AWS.
- **TAC's data and templates.** No download link in the paper or on arXiv. They may be available on request.
- **The 938 PassRole operations are a work list, not a count of attacks.** The list is also incomplete: only 359 of the 477 service files say which permissions an operation checks. A few services appear under two names, so there are some duplicates.
- **Abstract only:** the 2015 MulVAL field test and the talk on AWS's Threat Technique Catalog. **Not opened:** Bayesian attack graphs (2012) and the 2025 #P-completeness paper (title only).
- **The main session's numbers** (graph timing, the 1,024-combination test, 0 of 93) are repeated as given.

---

## Appendix: re-running my counts

The counting scripts were throwaway work files and are not kept in this folder.

| Script | Produces |
|---|---|
| `catalog_stats.py` | 93 AWS entries, permission counts, 420 and 194 prerequisite sentences |
| `awsref_stats.py` | 24,066 actions, 938 PassRole operations, 184 and 23 services |
| `tags_stats.py` | Comparison with iam-dataset tags |
| `worked_example.py` | Section 3.5 results (made-up account) |
| `make_path_json.py` | Section 4.3 example: computes the keys and checks that every reference resolves |
| `expand.py` | Builds this file and checks that every cited file and line exists |
