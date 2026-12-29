# Acme Health GRC Engineering Capstone

## Primary framework
My primary framework is CMMC Level 2, using NIST SP 800-171 as the control basis. The proposed federal pilot makes protection of controlled information a priority, and the NIST control families align with my policy-as-code work. I use the course's NIST SP 800-171 Revision 3 OSCAL catalog and retain the starter's CMMC practice references as a crosswalk. HIPAA and SOC 2 are relevant to the healthcare scenario, but this project is not a claim of certification under any framework.

## Control coverage

| Starter gap | CMMC practice | Implementation and enforcement |
|---|---|---|
| GAP-01: S3 encryption | SC.L2-3.13.11 | Customer-managed KMS key, S3 SSE-KMS, s3_kms_encryption.rego |
| GAP-02: DynamoDB encryption | SC.L2-3.13.11 | Customer-managed KMS key for DynamoDB, dynamodb_kms.rego |
| GAP-03: Non-TLS S3 requests | SC.L2-3.13.8 | Bucket policy denies insecure transport, s3_tls.rego |
| GAP-04: S3 versioning | MP.L2-3.8.9 | Uploads and evidence bucket versioning, s3_versioning.rego; supports protected retained versions, not a full backup program |
| GAP-05: Lambda VPC isolation | SC.L2-3.13.1 | Open; existing starter VPC is retained but Lambda placement is not implemented |
| GAP-06: Lambda resilience and tracing | SI.L2-3.14.6 | Open; concurrency, dead-letter handling and tracing remain future work |
| GAP-07: Broad IAM permissions | AC.L2-3.1.5 | Workload-scoped Lambda permissions, iam_least_privilege.rego |
| GAP-08: API Gateway protections | AU.L2-3.3.1 | Open; API access logging, throttling and applicable WAF protection remain future work |

CloudTrail additionally records AWS management events across regions with log-file validation. It does not replace application-level access logs.

## Design decisions
- **Region:** us-east-1, maintaining a consistent location for the existing sandbox resources. A real deployment would verify contractual and data residency requirements first.
- **Key custody:** customer-managed KMS key with rotation enabled, rather than relying exclusively on AWS-owned default keys.
- **Evidence vault:** versioned S3, KMS encryption and Object Lock in GOVERNANCE mode for 90 days. This protects retained evidence against routine deletion while remaining manageable in a training sandbox. Specifically privileged users can bypass governance retention, so it is not absolute immutability.
- **Deployment:** automatically apply only after a protected main-branch merge and successful policy checks. Separate OIDC plan and apply roles limit the authority of pull-request runs. No long-lived AWS access keys are stored in GitHub.
- **Account isolation:** one AWS sandbox account for this project. Production evidence should reside in a separate tightly controlled account with independent key and retention administration.
- **Control design:** Terraform fixes the actual configuration; five Rego policies prevent regression. This approach makes compliance checks part of development rather than a separate manual review.

## Pipeline and evidence
The workflow is .github/workflows/grc-gate.yml. Pull requests generate a Terraform plan and run Conftest; failure stops the workflow. After merging a compliant PR, the main-branch run checks its plan, applies it, signs the evidence using keyless Cosign and uploads the bundle and verification files to S3.

- Passing PR: https://github.com/shreyashankam7/cgep-app-starter/pull/1
- Successful deployment and evidence run: https://github.com/shreyashankam7/cgep-app-starter/actions/runs/52558814044 (commit f5cf11d5daad3e9a0ce3a031dfc1385cc28c2970).
- Blocked PR: https://github.com/shreyashankam7/cgep-app-starter/pull/2
- Negative pipeline run: https://github.com/shreyashankam7/cgep-app-starter/actions/runs/52560880655. Suspending uploads-bucket versioning triggered the CMMC MP.L2-3.8.9 policy denial. The PR was blocked and closed without merging; the apply and signing stages did not run.

Verification on December 29, 2026: 23 policy fixture tests passed; the deployed API returned a submission ID and received status for a fictional patient. The signed bundle, checksum and signature were verified in the vault. SHA-256 matched, Cosign verified the main-branch workflow identity and GitHub OIDC issuer, and S3 reported GOVERNANCE retention until March 29, 2027. The three evidence links were checked using authenticated S3 head-object calls. The vault is private, not public.

## OSCAL traceability
The files oscal/components/component-definition.json and oscal/profiles/cge-p-minimum.json passed Trestle validation. All five profile control IDs matched the official NIST SP 800-171 Rev 3 catalog and component implementation requirements. The component links real Terraform addresses and a specific verified signed run to the control statements. Its scope includes least privilege, event logging, protected retained versions, protection of information in transit/storage, and cryptographic protection. These mappings describe technical contributions, not proof that each complete requirement is satisfied.

## Trade-offs and next sprint
I prioritized five material gaps that can be demonstrated across all layers rather than claiming full compliance. Automatic apply makes evidence continuous but increases the importance of narrow privileges and branch protection. For production I would add mandatory independent review and a deployment approval gate, separate the evidence account, test recovery and restore procedures, strengthen monitoring and verify applicable cryptographic module requirements.

## What I did not get to
GAP-05, GAP-06 and GAP-08 remain open. The next sprint would integrate Lambda with the existing VPC, address resilience and tracing, and add API request logging, throttling and appropriate WAF coverage. I would also add scheduled access reviews, operational control evidence, data-event logging where needed, and independent assessment of the full framework. No real patient data was used in the smoke test.
