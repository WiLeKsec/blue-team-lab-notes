# Alert 1000 — Phishing Unfolding (SOC L1 Triage)

- **Platforma / scenariusz:** TryHackMe SOC Simulator — *Phishing Unfolding* ([link do scenariusza](https://tryhackme.com/soc-sim/scenarios))
- **Użyty SIEM:** Splunk
- **Werdykt:** `True Positive` (`Low`)
- **Eskalacja do L2:** Nie (szczegóły poniżej)

> Zgodnie z zasadami repozytorium wpis dokumentuje wyłącznie metodologię, użyte zapytania, ograniczenia logów i decyzję analityka L1.

## 1. Pojawienie się i przypisanie alertu

Po pojawieniu się pierwszego alertu w dashboardzie przypisuję zgłoszenie `1000` do siebie w kolejce alertów (`Alert queue`).

![Dashboard z pierwszym alertem](images/01-dashboard.png)

![Przypisanie alertu 1000 w kolejce](images/02-alert-queue.png)

## 2. Wstępne dane z karty alertu

| Pole | Wartość |
| :--- | :--- |
| ID zgłoszenia | `1000` |
| Tytuł | `Suspicious email from external domain.` |
| Kategoria | `Phishing` |
| Priorytet | `Low` (niski) |
| Kierunek | `inbound` (przychodzący) |
| Czas utworzenia alertu | `2026-12-29 17:54` |
| Czas z karty alertu | `2026-12-29 17:52:11.619` |
| Czas surowego logu (Splunk) | `2026-12-29 17:51:58.619 UTC` |
| Nadawca | `eileen[@]trendymillineryco[.]me` |
| Odbiorca | `support[@]tryhatme[.]com` |
| Temat | `Inheritance Alert: Unknown Billionaire Relative Left You Their Hat Fortunes` |
| Załączniki / linki | Brak (`None`) / Brak |

**Podsumowanie treści:** nadawca prosi o przesłanie danych bankowych w celu odebrania rzekomego spadku po miliarderze (socjotechnika oparta na obietnicy spadku i presji czasu — `immediately`).

## 3. Weryfikacja reputacji domeny (playbook)

Kieruję się wytycznymi triage'u firmy (playbook *Phishing Email Analysis*). Kolejnym krokiem jest sprawdzenie reputacji domeny nadawcy w narzędziu **TryDetectThis** (odpowiednik VirusTotal w tym środowisku).

![Playbook analizy phishingu](images/03-playbook.png)

Skan samej domeny `trendymillineryco.me` zwrócił **`Status: CLEAN`**. Brak trafień w bazie reputacyjnej nie oznacza jednak, że wiadomość jest bezpieczna — o ocenie przesądza treść wyłudzająca dane bankowe.

![Wynik TryDetectThis dla trendymillineryco.me](images/04-trydetectthis-clean.png)

## 4. Analiza w Splunku

### Powiązane maile dla domeny `trendymillineryco.me`

```spl
index=main "trendymillineryco.me"
```

Wynik zwraca dwie wiadomości:
1. **`17:51:58.619 UTC` (`inbound`)** — alert `1000` od `eileen[@]trendymillineryco[.]me` do `support[@]tryhatme[.]com`.
2. **`17:56:17.619 UTC` (`outbound`)** — wiadomość wychodząca o treści spamowej/scamowej z `support[@]tryhatme[.]com` do `lucie[@]trendymillineryco[.]me` (*„Get Your Degree Online in Hat Design Not Accredited”*). Nie zawiera danych bankowych ani odniesienia do wątku spadkowego.

![Wyniki Splunka dla trendymillineryco.me](images/05-splunk-domain.png)

### Zdarzenia powiązane z `support@tryhatme.com`

```spl
index=main datasource="email" "support@tryhatme.com"
```

Na **7 zdarzeń** powiązanych z adresem `support[@]tryhatme[.]com` (wszystkie bez załączników) składają się:
- **1 `inbound`** — alert `1000` (phishing spadkowy),
- **1 `internal`** — wygląda na zwykłą korespondencję służbową (`RE: New Product Launch - All Hands on Deck`),
- **5 `outbound`** — 1 wygląda na zwykłą korespondencję (`FWD: Vendor Showcase: Latest Hat Materials and Designs`), a pozostałe **4** mają treść spamową/scamową (wysłane między `17:56:17.619` a `18:17:35.619 UTC`).

Nie zaobserwowano żadnej odpowiedzi wysłanej do `eileen[@]trendymillineryco[.]me`. Wstępna hipoteza o możliwym nadużyciu skrzynki firmowej nie może zostać potwierdzona ani wykluczona, ponieważ w logach brakuje adresu IP nadawcy, pełnych nagłówków maila oraz logów logowań — dlatego zostawiam ją wyłącznie jako osobną wzmiankę.

![Zdarzenia support@tryhatme.com w Splunku — część 1](images/06-splunk-support-1.png)

![Zdarzenia support@tryhatme.com w Splunku — część 2](images/07-splunk-support-2.png)

## 5. Finalny raport (Case Report)

*(Zredagowany na podstawie zebranych danych przy wsparciu AI, a następnie ręcznie zweryfikowany z logami.)*

```text
Alert ID: 1000 | Title: Suspicious email from external domain. | Category: Phishing | Severity: Low | Verdict: True Positive

Metadata:
- Alert created: 2026-12-29 17:54 | Alert card time: 2026-12-29 17:52:11.619
- Splunk raw log time: 2026-12-29 17:51:58.619 UTC (_time: 2026-12-29T17:51:58.619+00:00)
- Source: index=main, source=eventcollector, sourcetype=_json, datasource=email

Email Details:
- Direction: inbound
- Sender: eileen[@]trendymillineryco[.]me -> Recipient: support[@]tryhatme[.]com
- Subject: Inheritance Alert: Unknown Billionaire Relative Left You Their Hat Fortunes
- Attachment / URLs: None / None
- Content: "A long lost billionaire relative has left you their secret hat empire To claim your inheritance send us your banking details immediately"

Verification:
- TryDetectThis (URL/IP Check on trendymillineryco[.]me): Status: CLEAN
- Rationale: Despite the CLEAN status, the email requests banking details under urgency ("immediately") to claim an alleged inheritance from an unknown billionaire relative.

Related Events (index=main, All time):
- Search for "trendymillineryco.me" returned 2 email events:
  1. 2026-12-29 17:51:58.619 UTC | inbound | eileen[@]trendymillineryco[.]me -> support[@]tryhatme[.]com (alert 1000)
  2. 2026-12-29 17:56:17.619 UTC | outbound | support[@]tryhatme[.]com -> lucie[@]trendymillineryco[.]me | Subject: "Get Your Degree Online in Hat Design Not Accredited" | Attachment: None
- The outbound message to lucie[@]trendymillineryco[.]me contains no banking details and differs in recipient and content with no thread reference; it is not confirmed as related to alert 1000.
- No other emails from eileen[@]trendymillineryco[.]me and no outbound reply to that sender were observed in the reviewed logs.

Separate Observation (Not Confirmed as Related to Alert 1000):
- Search for datasource="email" "support@tryhatme.com" returned 7 events (all with attachment: None):
  * 1 inbound (alert 1000, 17:51:58.619 UTC)
  * 1 internal (17:56:46.619 UTC, "RE: New Product Launch - All Hands on Deck")
  * 1 business-like outbound (18:10:03.619 UTC, "FWD: Vendor Showcase: Latest Hat Materials and Designs" -> arthur[@]hatfashionfair2022[.]com)
  * 4 spam/scam-like outbound emails:
    - 17:56:17.619 UTC -> lucie[@]trendymillineryco[.]me ("Get Your Degree Online in Hat Design Not Accredited")
    - 18:11:19.619 UTC -> josephine[@]yahoo[.]com ("Scam Alert Fake Hat Hotel Vouchers Up for Grabs")
    - 18:16:49.619 UTC -> burns[@]hatindustryinsights[.]xyz ("Time Traveling Hat Adventure Explore Ancient Lands for Cheap")
    - 18:17:35.619 UTC -> tobias[@]fashionforwardhats[.]me ("Scam Alert Fake Hat Hotel Vouchers Up for Grabs")

Data Limitations & Note:
- Raw JSON email logs contain only 8 fields (attachment, content, datasource, direction, recipient, sender, subject, timestamp), with no sender IP address or full email headers (the host and splunk_server fields belong to the Splunk lab/collector environment).
- Email account login logs are not present in the reviewed logs.
- Because sender IP addresses, full email headers, and login logs are unavailable, the origin of the 4 spam/scam-like outbound emails from support[@]tryhatme[.]com, spoofing, or account compromise cannot be verified; therefore, those outbound emails are left strictly as a separate observation.

Escalation Decision: No (no attachment, no URL, no observed reply or leaked banking details sent to eileen[@]trendymillineryco[.]me or trendymillineryco[.]me, no confirmed account compromise).

Recommended Actions:
- Block eileen[@]trendymillineryco[.]me and monitor/filter trendymillineryco[.]me.
- Advise recipients not to share banking details with this sender.
- Review the 4 outbound spam/scam-like emails if mail headers or login logs become available.
- Proceed to monitor and analyze subsequent alerts in the alert queue, prioritizing higher-severity events.
```
