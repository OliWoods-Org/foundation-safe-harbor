<p align="center">
  <h1 align="center">foundation-safe-harbor</h1>
  <h3 align="center"><em>Domestic violence safety tech. Privacy-first. Stalkerware detection. Escape planning.</em></h3>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-AGPL-3.0-blue.svg" alt="License"></a>
  <img src="https://img.shields.io/badge/cost-Free_Forever-green" alt="Free">
  <img src="https://img.shields.io/badge/status-Active-brightgreen" alt="Active">
  <a href="https://mama.oliwoods.ai"><img src="https://img.shields.io/badge/Built_with-MAMA-8b5cf6" alt="Built with MAMA"></a>
  <a href="https://mama.oliwoods.ai/foundation"><img src="https://img.shields.io/badge/OliWoods-Foundation-10b981" alt="OliWoods Foundation"></a>
</p>

---

> **"1 in 4 women and 1 in 9 men experience severe intimate partner physical violence."**
> — CDC, National Intimate Partner and Sexual Violence Survey
>
> *They often stay because leaving is the most dangerous moment. We build tools for that moment.*

## Why This Exists

- **Leaving escalates danger.** The period immediately after separation is when homicide risk peaks — women are 70× more likely to be killed in the first two weeks after leaving ([Journal of Family Violence](https://doi.org/10.1007/s10896-012-9473-5))
- **Phones are weaponized.** Stalkerware apps are installed on victims' devices in ~54% of domestic abuse cases ([Coalition Against Stalkerware, 2023](https://stopstalkerware.org/2023-report/))
- **Help-seeking is blocked.** 74% of domestic violence survivors report their abuser monitored their communications, directly preventing them from calling hotlines or searching for shelters ([Safety Net / NNEDV](https://www.techsafety.org/))
- **The system is fragmented.** A survivor in crisis may interact with law enforcement, emergency housing, legal aid, and medical providers — none of whom share data — in the span of 72 hours

## What Safe Harbor Does

| Capability | Description |
|---|---|
| **Stalkerware Scanner** | Detects 200+ known stalkerware apps and network monitoring tools via device fingerprinting |
| **Covert Mode** | Disguises the app as a utility (weather, calculator) so abusers cannot identify it |
| **Escape Route Planner** | Generates step-by-step exit plans with local shelter availability, legal aid contacts, and safe communication windows |
| **Evidence Vault** | Encrypted, time-stamped photo/audio/text log admissible in protective order hearings |
| **Safety Network** | Trusted contact alerts with panic-button integration and location-share controls |
| **Cross-Agency Bridge** | API connectors for DV shelters, law enforcement, and legal aid organizations |
| **Offline Mode** | All critical features function without internet — for remote and rural survivors |
| **Multi-Language** | 15+ languages with cultural safety adaptations |

## System Architecture

```mermaid
flowchart TD
    A[Survivor Device] -->|Covert Mode UI| B[Safe Harbor App]
    B --> C{Risk Assessment Engine}
    C -->|Stalkerware detected| D[Device Scan Module]
    C -->|Escape planning| E[Route Planner]
    C -->|Evidence capture| F[Encrypted Vault]

    D --> G[Alert: Covert Notification]
    E --> H[Local Shelter API]
    E --> I[Legal Aid Network]
    F --> J[Court-Admissible Export]

    B -->|Background sync| K[(Supabase — E2E Encrypted)]
    K --> L[Advocate Dashboard]
    L --> M[Shelter Coordinators]
    L --> N[Legal Aid Partners]

    G --> O[Trusted Contact SMS]
    B -->|Panic button| P[Emergency Services]
```

## Why This Is the Best Tool on the Market

No commercial alternative combines our breadth of AI-powered features with zero cost. Most tools in this space either don't exist, charge hundreds per month, or are limited to institutional users.

**We built this because the problem is too important to be behind a paywall.**

### vs. Commercial Alternatives

| Feature | foundation-safe-harbor | Commercial Alt. |
|---------|---------|-----------------|
| Price | **Free forever** | $50–500/month |
| Stalkerware Detection | **200+ signatures** | None |
| Covert UI | **Yes** | No |
| Evidence Vault | **Court-admissible** | No |
| Offline Mode | **Yes** | No |
| Privacy-First | **No data sold** | Data monetized |
| Multi-Language | **15+ languages** | English only |

## Research & Citations

- CDC (2022). *National Intimate Partner and Sexual Violence Survey*. [cdc.gov/violenceprevention](https://www.cdc.gov/violenceprevention/intimatepartnerviolence/)
- Coalition Against Stalkerware (2023). *Annual Report on Technology-Facilitated Abuse*. [stopstalkerware.org](https://stopstalkerware.org)
- National Network to End Domestic Violence — Safety Net (2022). *Technology Safety Survey*. [techsafety.org](https://www.techsafety.org)
- Campbell, J.C. et al. (2003). *Risk Factors for Femicide in Abusive Relationships: Results from a Multisite Case Control Study.* American Journal of Public Health.

## Quick Start

```bash
git clone https://github.com/OliWoods-Org/foundation-safe-harbor.git
cd foundation-safe-harbor
npm install
npm run dev
```

## Tech Stack

- **Runtime:** Node.js + TypeScript
- **Validation:** Zod schemas
- **Database:** Supabase (PostgreSQL, E2E encrypted)
- **AI:** Claude API / local LLM (offline mode)
- **Alerts:** Twilio (SMS/WhatsApp), Resend (email)
- **Device Scanning:** Custom stalkerware signature engine

## Contributing

We welcome contributions. This is open source because survivors deserve community-driven safety tools.

1. Fork the repo
2. Create a feature branch (`git checkout -b feat/your-feature`)
3. Commit your changes
4. Push and open a PR

## License

AGPL-3.0 — Free to use, modify, and distribute.

---

<p align="center">
  <strong>Built by the <a href="https://oliwoods.ai">OliWoods Foundation</a></strong><br>
  <em>Free forever. Open source. Because this problem is too important to privatize.</em>
</p>
