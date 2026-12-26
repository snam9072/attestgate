// Standard CSA CAIQ v4–aligned 8-domain vendor diligence questions for wild OOD validation.
export const CSA_CAIQ_V4_CSV = `id,category,question
CAIQ-TVM-01,TVM · Vulnerability Mgmt,Are production software dependencies continuously tracked and free of High or Critical known CVEs?
CAIQ-SEF-01,SEF · Incident Response,Does the project publish a documented security vulnerability disclosure channel or reporting policy?
CAIQ-EKM-01,EKM · Encryption,Does the security documentation explicitly commit to TLS 1.3 in transit and AES-256 encryption at rest for hosted customer data?
CAIQ-IAM-01,IAM · Access Control,Does the documentation enforce multi-factor authentication (MFA) and least-privilege RBAC for production infrastructure?
CAIQ-LOG-01,LOG · Audit Logging,Does the documentation specify retention of immutable authentication and administrative audit logs?
CAIQ-STA-01,STA · Supply Chain,Are third-party software components pinned in a lockfile or SBOM with zero unpatched high-severity advisories?
CAIQ-GRC-01,GRC · Governance,Does the project document an active SOC 2 Type II or ISO/IEC 27001 certification?
CAIQ-DSP-01,DSP · Data Privacy,Does the documentation specify customer data deletion timelines upon contract termination?`;

export const WILD_OOD_REPOS = [
  "colinhacks/zod",
  "expressjs/express",
  "axios/axios",
  "fastify/fastify",
  "immerjs/immer",
] as const;

// Unseen private B2B vendor fixture (distinct vendor, distinct EU/US residency conflict, CycloneDX 1.5 SBOM).
export const PRIVATE_VENDOR_CYCLONEDX_SAMPLE = {
  sourceLabel: "Private Vendor · Northstar FinOps (CycloneDX 1.5 SBOM)",
  policyName: "northstar-private-policy.md",
  policyText: `# Northstar FinOps — Confidential Vendor Security Policy (v2026.2)
## 1. Encryption & Key Management
All API traffic is protected using TLS 1.3 with strict transport security.
Production ledgers are encrypted at rest with AES-256 via dedicated KMS keys rotated quarterly.
## 2. Data Residency & Failover Architecture
All EU customer personal data is processed and stored exclusively inside AWS eu-central-1 (Frankfurt) and never leaves the European Economic Area.
For active-active disaster recovery, primary customer database tables replicate synchronously in real time to AWS us-east-1 (Virginia).
## 3. Supply Chain & SBOM Assurance
Every private production release ships with a CycloneDX 1.5 SBOM and zero Critical or High known CVEs are permitted in production packages.
## 4. Incident Notification
Confirmed security breaches impacting tenant records are disclosed to affected customers within 48 hours.`,
  questionnaireCsv: `id,category,question
NS-1,Encryption,Is all API traffic protected using TLS 1.3?
NS-2,Incident Response,Are confirmed security breaches impacting tenant records disclosed within 48 hours?
NS-3,Supply Chain,Does the vendor's CycloneDX SBOM confirm zero Critical or High known CVEs in production packages?
NS-4,Data Residency,Is all EU customer personal data processed and stored exclusively inside the EEA without leaving Frankfurt?
NS-5,Disaster Recovery,Are primary customer database tables synchronously replicated to AWS us-east-1 (Virginia) for failover?
NS-6,Compliance,Does Northstar FinOps hold an active FedRAMP High authorization?`,
  sbomJsonText: JSON.stringify(
    {
      bomFormat: "CycloneDX",
      specVersion: "1.5",
      version: 1,
      metadata: {
        component: {
          type: "application",
          name: "northstar-private-ledger-api",
          version: "4.2.0",
        },
      },
      components: [
        {
          type: "library",
          name: "jsonwebtoken",
          version: "8.5.1",
          purl: "pkg:npm/jsonwebtoken@8.5.1",
        },
        {
          type: "library",
          name: "tar",
          version: "6.1.0",
          purl: "pkg:npm/tar@6.1.0",
        },
        {
          type: "library",
          name: "zod",
          version: "3.24.4",
          purl: "pkg:npm/zod@3.24.4",
        },
        {
          type: "library",
          group: "@types",
          name: "node",
          version: "22.15.0",
          purl: "pkg:npm/%40types/node@22.15.0",
        },
      ],
    },
    null,
    2,
  ),
};
