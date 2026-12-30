# Phishing - analiza wiadomości i triage SOC L1

## Założenia i pytania, na które chcę odpowiedzieć

- Dlaczego phishing jest aż tak ważnym zagrożeniem?
- Jakie są najczęstsze typy ataków i techniki phishingowe?
- Jak działa poczta elektroniczna i jak wykorzystać tę wiedzę podczas analizy?
- Jak wygląda procedura analizy podejrzanego maila krok po kroku?
- Jak rozpoznać, kiedy sprawa wymaga eskalacji do L2?
- Jak napisać krótki, konkretny raport z analizy?

---

## 1. Wstęp - czym jest phishing i dlaczego nadal jest problemem?

Mimo rozwoju technologii i coraz bardziej zaawansowanych narzędzi bezpieczeństwa phishing nadal pozostaje jedną z najpopularniejszych i najskuteczniejszych metod ataku w cyberprzestrzeni.

Opiera się przede wszystkim na tzw. socjotechnice (*social engineering*), czyli manipulowaniu, oszukiwaniu i wpływaniu na drugą osobę w taki sposób, aby nakłonić ją do wykonania określonej czynności. Może to być podanie danych logowania, kliknięcie złośliwego linku, otwarcie załącznika czy nawet wykonanie przelewu na konto atakującego.

Dlaczego jest to aż tak skuteczne? Ponieważ zamiast próbować przełamać zabezpieczenia techniczne, atakujący często wykorzystuje najsłabszy element całego procesu - ludzkie zaufanie i nieuwagę.

### Najczęstsze typy ataków phishingowych

Zanim przejdę do samej analizy maila, warto rozróżnić kilka pojęć:

- **Phishing** - najczęściej masowe wiadomości podszywające się pod znane firmy, banki czy usługi internetowe. Celem jest zazwyczaj wyłudzenie danych lub nakłonienie użytkownika do wykonania określonej czynności.
- **Spear phishing** - bardziej ukierunkowany atak, przygotowany z myślą o konkretnej osobie lub organizacji. Wiadomość może zawierać prawdziwe imię, nazwisko, stanowisko czy informacje dotyczące firmy.
- **Whaling** - odmiana spear phishingu skierowana przede wszystkim do osób na wysokich stanowiskach, np. dyrektorów i członków zarządu.
- **BEC (*Business Email Compromise*)** - atak polegający na podszywaniu się pod pracownika, przełożonego, kontrahenta lub przejęciu prawdziwego konta pocztowego. Częstym celem jest wyłudzenie pieniędzy, zmiana numeru rachunku bankowego lub uzyskanie poufnych informacji.
- **Clone phishing** - wykorzystanie wcześniej otrzymanej, prawdziwej wiadomości do stworzenia jej fałszywej kopii, np. z podmienionym załącznikiem lub linkiem.
- **Smishing / Vishing / Quishing** - odpowiednio phishing za pomocą SMS-ów, rozmów telefonicznych oraz kodów QR.

### Najczęstsze techniki i sygnały ostrzegawcze (*red flags*) w mailach phishingowych

- **Spoofing adresów i domeny łudząco podobne (*typosquatting*)** - podszywanie się pod zaufane źródło przez wykorzystanie sfałszowanych danych nadawcy lub rejestrację domeny różniącej się od oryginału zaledwie jednym znakiem. Przykładowo `microsof[.]com` zamiast `microsoft[.]com`. Warto też zwracać uwagę na znaki z innych alfabetów, które wizualnie przypominają litery łacińskie (*homograph attack* / IDN).
- **Nagłe zdarzenia i presja czasu** - tworzenie poczucia zagrożenia, np. informacja o zablokowaniu konta w ciągu 24 godzin albo konieczności natychmiastowego potwierdzenia płatności.
- **Imitacja brandingu** - w obecnych czasach, przy powszechnej dostępności sztucznej inteligencji, stosunkowo łatwo przygotować stronę łudząco podobną do oryginalnej. Można skopiować logo, kolorystykę, układ strony, a nawet całe formularze logowania. Przykładem są fałszywe strony podszywające się pod Allegro, banki czy popularne usługi internetowe.
- **Ukryte lub skrócone linki** - adres docelowy może być zamaskowany za przyciskiem, tekstem lub skracaczem URL. Dlatego nie patrzę wyłącznie na to, co widzę w treści wiadomości, ale sprawdzam rzeczywisty adres, do którego prowadzi odnośnik.
- **Podejrzane załączniki** - pliki udające dokumenty, faktury czy zdjęcia, a w rzeczywistości zawierające złośliwy kod. Przykładem może być `fotografia.pdf.exe` (podwójne rozszerzenie). Trzeba pamiętać, że system Windows może domyślnie ukrywać znane rozszerzenia plików.
- **Nietypowe prośby** - prośba o podanie hasła, kodu MFA, wykonanie przelewu, zmianę numeru rachunku lub otwarcie dokumentu, którego się nie spodziewaliśmy.
- **Kody QR** - mogą prowadzić do fałszywych stron logowania, a sam adres docelowy jest mniej widoczny niż w tradycyjnym linku.

Warto również zwrócić uwagę na sposób zwracania się do odbiorcy. W phishingu masowym często spotykamy bezosobowe zwroty typu „Drogi Kliencie”, ponieważ wiadomość jest przygotowana do wysyłki do wielu osób jednocześnie.

Nie traktuję jednak tego jako reguły. W przypadku spear phishingu czy BEC wiadomość może być bardzo dobrze spersonalizowana, poprawna językowo i pozbawiona oczywistych błędów. Sama obecność literówek również nie przesądza o phishingu.

**Najważniejsze:** pojedynczy *red flag* nie jest jeszcze dowodem ataku. Dopiero połączenie kilku niezależnych sygnałów pozwala wyciągnąć bardziej wiarygodny wniosek.

> [!WARNING]
> **Bezpieczeństwo podczas analizy:** pracując z podejrzanym mailem, nie klikam linków ani nie otwieram i nie uruchamiam załączników na zwykłej stacji roboczej. W ten sposób łatwo narazić siebie i firmę na infekcję, a dodatkowo można potwierdzić atakującemu, że adres e-mail jest aktywny. Podejrzane próbki analizuję wyłącznie w odpowiednio odizolowanym środowisku testowym (sandbox / VM) i zgodnie z procedurami organizacji.

---

## 2. Co właściwie dzieje się z mailem po drodze?

Żeby później umieć czytać nagłówki, warto najpierw wiedzieć, jak poczta elektroniczna działa od strony technicznej.

W uproszczeniu wygląda to następująco:

1. Nadawca (np. `jan@firma-a.pl`) tworzy wiadomość w swoim kliencie pocztowym (**MUA** - *Mail User Agent*). Wiadomość trafia za pomocą **SMTP** do serwera obsługującego pocztę nadawcy.
2. Serwer nadawcy (**MTA** - *Mail Transfer Agent*) sprawdza rekord DNS **MX** (*Mail Exchange*) domeny odbiorcy, aby dowiedzieć się, na jaki serwer należy dostarczyć wiadomość.
3. Wiadomość jest przekazywana przez **SMTP** do serwera pocztowego odbiorcy. Po drodze może przejść przez dodatkowe bramki bezpieczeństwa, filtry antyspamowe i systemy antywirusowe.
4. Serwer odbiorcy przyjmuje wiadomość i umieszcza ją w odpowiedniej skrzynce pocztowej.
5. Odbiorca (np. `anna@firma-b.pl`) odczytuje wiadomość za pomocą aplikacji pocztowej. Do synchronizacji skrzynki najczęściej wykorzystywany jest **IMAP**, natomiast **POP3** tradycyjnie służy do pobierania wiadomości na urządzenie lokalne. W przypadku poczty webowej dostęp odbywa się przez przeglądarkę, najczęściej za pomocą **HTTPS**.

### Dlaczego ta wiedza przydaje mi się podczas analizy?

Przede wszystkim dlatego, że wiadomość e-mail to nie tylko treść, którą widzę w Outlooku czy Gmailu.

Każdy mail składa się z nagłówków (*headers*) oraz właściwej treści (*body*). W nagłówkach znajdują się m.in. informacje o nadawcy, odbiorcy, serwerach pośredniczących, czasie wysłania i wynikach uwierzytelniania.

Istotne jest też rozróżnienie dwóch rzeczy:

- **Nagłówki wiadomości** - zawierają informacje widoczne m.in. w polach `From`, `To`, `Subject`.
- **Koperta SMTP (*SMTP envelope*)** - zawiera informacje wykorzystywane podczas transportu wiadomości, m.in. adres `MAIL FROM` i adresy odbiorców przekazywane w `RCPT TO`.

Te dane nie zawsze są identyczne. I właśnie dlatego sam adres widoczny w polu `From` nie wystarczy do potwierdzenia, kto faktycznie wysłał wiadomość.

Dodatkowo serwery pocztowe dodają do wiadomości nagłówki `Received`, dzięki którym można odtworzyć jej drogę pomiędzy kolejnymi serwerami. To jeden z powodów, dla których podczas analizy warto korzystać z pełnego źródła wiadomości (*raw source*), a nie tylko z widoku w kliencie pocztowym.

---

## 3. Zbieranie informacji z nagłówków (Email Header)

Pierwszym krokiem właściwej analizy jest sprawdzenie pełnych nagłówków wiadomości.

W zależności od używanego środowiska można skorzystać z opcji wyświetlenia oryginalnej wiadomości (`Show original` / `View message source`) lub pobrać wiadomość w formacie `.eml`.

Do wstępnej analizy nagłówków przydatne są m.in.:

- **Google Admin Toolbox Messageheader**
- **Microsoft Message Header Analyzer**
- analiza ręczna w surowym źródle wiadomości

Sprawdzam przede wszystkim następujące pola:

- [ ] **`From`** - kto jest widocznym nadawcą? Sprawdzam zarówno adres e-mail, jak i nazwę wyświetlaną. Ta druga może zostać dowolnie ustawiona i nie potwierdza tożsamości nadawcy.
- [ ] **`Reply-To`** - na jaki adres zostanie skierowana odpowiedź? Jeżeli widoczny nadawca deklaruje, że reprezentuje bank, a odpowiedź prowadzi do zupełnie innej domeny, jest to sygnał wymagający sprawdzenia.
- [ ] **`Return-Path`** - adres nadawcy na poziomie koperty SMTP, wykorzystywany m.in. do obsługi wiadomości zwrotnych. Porównuję go z pozostałymi danymi, ale pamiętam, że nie musi być identyczny z `From`.
- [ ] **`To` / `CC` / `BCC`** - sprawdzam dostępnych odbiorców. Ważna uwaga: pole `BCC` jest zazwyczaj usuwane z dostarczanej wiadomości, dlatego jego brak jest normalny. Liczbę faktycznych odbiorców lepiej sprawdzić w narzędziach administracyjnych, np. w *message trace*.
- [ ] **`Subject`** - czy temat sugeruje pilną płatność, reset hasła, blokadę konta lub inne nagłe zdarzenie? To częsty sposób wywierania presji na odbiorcy.
- [ ] **`Date`** - kiedy wiadomość została wysłana? Sprawdzam, czy czas pasuje do kontekstu. Pamiętam jednak, że pole `Date` jest deklarowane przez nadawcę, więc nie traktuję go jako jedynego wiarygodnego źródła czasu.
- [ ] **`Message-ID`** - identyfikator wiadomości. Przydatny przy korelowaniu zdarzeń i wyszukiwaniu tej samej wiadomości w systemach pocztowych.
- [ ] **`Received`** - najważniejszy element przy odtwarzaniu trasy wiadomości. Sprawdzam serwery pośredniczące, adresy IP oraz znaczniki czasu.
- [ ] **`Authentication-Results`** - sprawdzam wyniki SPF, DKIM i DMARC dodane przez serwer odbiorczy. Muszę jednak upewnić się, że analizuję wpis pochodzący z zaufanej infrastruktury, a nie pole spreparowane przez nadawcę.

### Jak czytać pole `Received`?

To szczególnie ważne, ponieważ wiele informacji o pochodzeniu wiadomości można znaleźć właśnie tutaj.

Serwery SMTP dopisują kolejne wpisy `Received` na początku nagłówków. W praktyce oznacza to, że:

- Najwyższy wpis jest zazwyczaj najnowszy.
- Niższe wpisy opisują wcześniejsze etapy transportu.
- Żeby odtworzyć trasę wiadomości chronologicznie, czytam je od dołu do góry.

> [!NOTE]
> **Ważna uwaga:** nie ufam automatycznie wszystkim wpisom `Received`. Część starszych linii mogła zostać dodana jeszcze przed wejściem wiadomości do zaufanej infrastruktury i może być sfałszowana. Najbardziej interesują mnie wpisy dodane przez znane i kontrolowane serwery pocztowe. Warto też porównać je z logami systemu pocztowego.

Przy analizie adresu IP zwracam uwagę na:

- reputację i ewentualne powiązania z infrastrukturą złośliwą;
- właściciela adresu, operatora i ASN;
- zgodność z deklarowanym dostawcą poczty;
- lokalizację geograficzną jako dodatkową wskazówkę, a nie dowód.

Do tego celu można wykorzystać np. **IPinfo** lub **Cisco Talos Intelligence**.

Nie należy zakładać, że IP widoczne w nagłówku zawsze należy do komputera atakującego. Może to być adres serwera pośredniczącego, bramki pocztowej lub dostawcy usługi.

---

## 4. Weryfikacja uwierzytelniania poczty (SPF, DKIM, DMARC)

Po sprawdzeniu podstawowych nagłówków przechodzę do uwierzytelniania wiadomości.

SPF, DKIM i DMARC to trzy mechanizmy, które pomagają ograniczyć podszywanie się pod domeny. Nie należy jednak traktować ich jako gwarancji, że wiadomość jest bezpieczna.

| Mechanizm | Co sprawdza? | Na co zwracam uwagę jako L1? |
| :--- | :--- | :--- |
| **SPF** (*Sender Policy Framework*) | Czy IP serwera wysyłającego jest uprawnione do wysyłania wiadomości w imieniu domeny użytej w `MAIL FROM` (lub w odpowiednich przypadkach `HELO`/`EHLO`). | `softfail` (`~all`) oraz `fail` (`-all`) wymagają sprawdzenia. Sam wynik nie przesądza o phishingu. |
| **DKIM** (*DomainKeys Identified Mail*) | Czy podpis kryptograficzny wiadomości jest prawidłowy. Podpis obejmuje wybrane nagłówki i skrót treści, a klucz publiczny pobierany jest z DNS domeny podpisującej. | Sprawdzam wynik podpisu oraz domenę podpisującą (`d=`). `fail`, `permerror` lub brak podpisu mogą wymagać dodatkowej analizy. |
| **DMARC** (*Domain-based Message Authentication, Reporting and Conformance*) | Czy domena z widocznego pola `From` jest zgodna (*aligned*) z uwierzytelnioną domeną SPF lub DKIM oraz jaka jest polityka domeny na wypadek niepowodzenia weryfikacji. | Sprawdzam wynik DMARC, zgodność domen oraz politykę `none`, `quarantine` lub `reject`. |

### Kilka istotnych szczegółów

**SPF:**

- `pass` - serwer jest uprawniony do wysyłania wiadomości w ramach sprawdzanej domeny.
- `softfail` - serwer nie jest autoryzowany, ale polityka domeny nie oznacza tego jako twardego odrzucenia.
- `fail` - serwer nie przeszedł weryfikacji.
- `none` - brak odpowiedniej polityki SPF.
- `temperror` / `permerror` - odpowiednio błąd tymczasowy lub trwały podczas sprawdzania.

**Ważne:** SPF nie sprawdza bezpośrednio domeny widocznej w `From`. Weryfikuje domenę z koperty SMTP. Dodatkowo przekazywanie wiadomości przez inne serwery (*forwarding*) może powodować problemy z wynikiem SPF.

**DKIM:**

- `pass` oznacza, że podpis kryptograficzny został poprawnie zweryfikowany.
- `fail` może wskazywać na zmodyfikowanie podpisanej części wiadomości albo inny problem z weryfikacją.
- `none` oznacza brak podpisu DKIM.
- `permerror` może wskazywać na trwały problem z konfiguracją lub weryfikacją podpisu.

Sama poprawna weryfikacja DKIM nie oznacza jeszcze, że nadawcą jest firma widoczna w polu `From`. Dlatego zwracam uwagę na domenę podpisującą i jej zgodność z domeną autora wiadomości.

**DMARC:**

DMARC wykorzystuje wyniki SPF i DKIM, ale dodaje do tego mechanizm *alignment*, czyli zgodności domen.

W uproszczeniu: przynajmniej jeden z mechanizmów (SPF lub DKIM) musi przejść weryfikację i być zgodny z domeną widoczną w `From`.

Polityka domeny określa preferowany sposób postępowania z wiadomościami, które nie przejdą DMARC:

- `p=none` - monitorowanie, bez żądania kwarantanny lub odrzucenia.
- `p=quarantine` - prośba o potraktowanie wiadomości jako podejrzanej, np. przez skierowanie do spamu.
- `p=reject` - prośba o odrzucenie wiadomości.

Ostateczne działanie zależy również od decyzji serwera odbiorczego.

> [!IMPORTANT]
> **Najważniejsza rzecz do zapamiętania:** SPF, DKIM i DMARC pomagają zweryfikować domeny i źródło wiadomości, ale nie analizują jej intencji. Prawdziwe konto firmowe może zostać przejęte, a wiadomość wysłana z poprawnie uwierzytelnionej infrastruktury nadal może zawierać złośliwy link.

---

## 5. Analiza treści (Body), linków i załączników

Po przeanalizowaniu nagłówków przechodzę do samej zawartości wiadomości. W tym miejscu interesują mnie przede wszystkim linki, załączniki, kontekst wiadomości i sposób, w jaki próbuje ona wpłynąć na odbiorcę.

### Analiza linków

- **Wyciągam linki bez klikania** - korzystam z **CyberChef**, narzędzi do ekstrakcji URL lub sprawdzam kod HTML wiadomości. Szczególną uwagę zwracam na odnośniki ukryte pod przyciskami, tekstami i obrazami.
- **Porównuję widoczny tekst z faktycznym adresem URL** - przycisk może wyglądać jak oficjalny link do banku, a w rzeczywistości prowadzić do zupełnie innej domeny.
- **Sprawdzam przekierowania** - skracacze linków i kolejne przekierowania mogą ukrywać końcową stronę docelową. Pomocne są narzędzia takie jak `wheregoes.com` lub `urlscan.io`.
- **Sprawdzam domenę docelową** - zwracam uwagę na literówki, podejrzane subdomeny, Punycode i nietypowe rozszerzenia.
- **Zwracam uwagę na *tracking pixels*** - niewidoczne elementy wiadomości mogą służyć do sprawdzania, czy wiadomość została otwarta. Sam *tracking pixel* nie jest jednak dowodem phishingu.

> [!WARNING]
> **Ważne:** analizując link, nie otwieram go ręcznie w zwykłej przeglądarce. Nawet samo odwiedzenie strony może ujawnić informacje o analityku, uruchomić przekierowanie lub doprowadzić do niepożądanej interakcji.

### Analiza załączników

Jeżeli wiadomość zawiera załącznik, zaczynam od jego identyfikacji, ale bez uruchamiania.

- **Sprawdzam rzeczywisty typ pliku.** Nie polegam wyłącznie na rozszerzeniu, ponieważ może zostać zmienione. Do weryfikacji sygnatury pliku można wykorzystać polecenie:

  ```console
  # Terminal w Linuxie
  file podejrzany_zalacznik
  ```

- **Obliczam hash pliku.** Preferuję SHA-256, ponieważ jest powszechnie wykorzystywany do identyfikacji próbek malware.

  ```console
  # Terminal w Linuxie
  sha256sum podejrzany_zalacznik
  ```

  ```powershell
  # Windows PowerShell
  Get-FileHash .\podejrzany_zalacznik -Algorithm SHA256
  ```

- **Sprawdzam hash w bazach zagrożeń.** Przydatne są m.in. **VirusTotal** i **MetaDefender Cloud**. Najpierw wyszukuję hash, zamiast od razu przesyłać cały plik.
- **Analizuję podejrzane ciągi i zawartość.** **CyberChef** może pomóc w dekodowaniu Base64, analizie zakodowanych fragmentów czy innych transformacjach danych.
- **Sprawdzam wynik w sandboxie.** Jeżeli próbka jest nieznana lub wymaga analizy zachowania, można wykorzystać **ANY.RUN**, **Hybrid Analysis** albo **Joe Security**.

W przypadku załączników zwracam uwagę m.in. na pliki wykonywalne, skrypty, skróty, archiwa oraz dokumenty mogące uruchamiać makra lub inne aktywne elementy.

> [!NOTE]
> **Uwaga dotycząca wyników skanowania:** brak detekcji w VirusTotal nie oznacza, że plik jest bezpieczny. Nowe lub odpowiednio zmodyfikowane malware może nie być jeszcze rozpoznawane przez silniki antywirusowe.

### Narzędzia do automatyzacji analizy

Przydatnym rozwiązaniem jest również **PhishTool**, które pozwala zebrać i uporządkować wiele informacji dotyczących podejrzanej wiadomości, w tym nagłówki, linki, załączniki i dane o zagrożeniu.

Takie narzędzia mogą znacznie przyspieszyć triage, ale nie zastępują samodzielnej weryfikacji wyników.

> [!IMPORTANT]
> **Ważne z perspektywy SOC:** przesyłanie próbek do zewnętrznych usług może ujawnić informacje firmowe. VirusTotal udostępnia przesłane materiały w ramach swojego ekosystemu, a wyniki `urlscan.io` mają różne poziomy widoczności. Przed przesłaniem firmowego maila, załącznika lub adresu URL sprawdzam politykę organizacji i wybieram odpowiedni, zatwierdzony sposób analizy. Szczególną ostrożność zachowuję przy linkach zawierających tokeny, identyfikatory sesji i dane osobowe.

---

## 6. Defang URL / IoC (bezpieczny zapis w raporcie)

Po zidentyfikowaniu podejrzanych artefaktów muszę zadbać o to, aby nikt nie uruchomił ich przypadkowo podczas czytania raportu lub ticketu.

Dlatego stosuję tzw. *defanging*, czyli neutralizowanie adresów URL, domen, IP i adresów e-mail.

Przykłady:

| Surowy artefakt | Bezpieczny zapis (*defanged*) |
| :--- | :--- |
| `[https://login.example.com](https://login.example.com)` | `hxxps://login[.]example[.]com` |
| `[http://evil.example.org/login](http://evil.example.org/login)` | `hxxp://evil[.]example[.]org/login` |
| `203.0.113.10` | `203[.]0[.]113[.]10` |
| `attacker@example.com` | `attacker[@]example[.]com` |

Defanging mogę wykonać ręcznie albo wykorzystać operację **Defang URL** w CyberChef.

W raporcie zachowuję wszystkie informacje potrzebne do identyfikacji artefaktu, ale w formie ograniczającej ryzyko przypadkowego kliknięcia.

---

## 7. Werdykt L1 i kryteria eskalacji do L2

Po zebraniu wszystkich informacji przechodzę do oceny incydentu.

Nie opieram werdyktu na jednym wyniku z VirusTotal, samym SPF ani pojedynczym podejrzanym linku. Łączę informacje z nagłówków, treści, reputacji domeny, analizy załączników i kontekstu organizacji.

### Priorytetyzacja zgłoszeń

W pierwszej kolejności oceniam potencjalną szkodliwość i pilność zdarzenia, a dopiero później kolejność chronologiczną w ramach podobnego priorytetu.

Sprawdzam m.in.:

- Czy wiadomość trafiła do jednej skrzynki, czy do większej liczby użytkowników?
- Czy odbiorcą jest zwykły pracownik, administrator czy osoba z kadry zarządzającej?
- Czy użytkownik kliknął link, podał dane logowania lub uruchomił załącznik?
- Czy w logach SIEM / EDR widać dodatkową aktywność po otrzymaniu wiadomości?
- Czy wiadomość dotyczy płatności, danych firmowych lub dostępu do krytycznych systemów?

Ważny jest też kontekst. Podejrzana wiadomość wysłana do konta z uprawnieniami administratora może stanowić większe ryzyko niż podobna wiadomość dostarczona na zwykłą skrzynkę pracownika.

### Możliwe werdykty

- **False Positive (FP)** - fałszywy alarm. System wykrył coś podejrzanego, ale po analizie okazuje się, że wiadomość jest bezpieczna, a detekcja była błędna.
- **Benign True Positive (BTP)** - wykryte zdarzenie faktycznie pasuje do reguły, ale jest legalne lub autoryzowane, np. kontrolowana kampania phishingowa przeprowadzana przez dział bezpieczeństwa.
- **True Positive (TP)** - potwierdzona złośliwa wiadomość lub próba phishingu, np. próba wyłudzenia danych logowania albo podszywanie się pod kontrahenta w celu uzyskania przelewu.

Terminologia BTP może różnić się między organizacjami, dlatego zawsze warto trzymać się klasyfikacji przyjętej w wewnętrznym playbooku.

**Istotne rozróżnienie:** TP nie oznacza automatycznie, że doszło do skutecznego włamania. Złośliwa wiadomość może zostać wykryta i zablokowana, zanim użytkownik w ogóle ją otworzy. Dlatego osobno dokumentuję status interakcji i ewentualnej kompromitacji.

### Kiedy eskalować do L2?

Nie każde podejrzane zgłoszenie musi od razu trafiać do L2, ale są sytuacje, w których nie warto zwlekać.

- [ ] Użytkownik podał dane logowania na podejrzanej stronie, zatwierdził nieoczekiwane żądanie MFA lub ujawnił inne dane uwierzytelniające.
- [ ] Użytkownik uruchomił podejrzany załącznik lub po jego otwarciu pojawiła się nietypowa aktywność systemu.
- [ ] W logach EDR / SIEM pojawiają się dodatkowe sygnały, np. podejrzane procesy, połączenia wychodzące, pobieranie plików lub oznaki komunikacji C2.
- [ ] Kampania obejmuje wiele skrzynek lub jest wymierzona w konta uprzywilejowane, administratorów albo kadrę zarządzającą.
- [ ] Istnieje podejrzenie BEC, szczególnie jeśli wiadomość dotyczy przelewów, faktur, zmiany danych płatniczych lub poufnych informacji.
- [ ] Brakuje odpowiedniego playbooka, a zdarzenie wykracza poza zakres standardowej analizy L1.

Warto pamiętać, że samo kliknięcie linku nie jest równoznaczne z kompromitacją konta. Nie oznacza to jednak, że można je zignorować. Sprawdzam, dokąd prowadził link, czy użytkownik wprowadził dane, czy coś pobrał i czy system zarejestrował podejrzaną aktywność.

### Co może zrobić L1 przed eskalacją?

W granicach przyznanych uprawnień i zgodnie z playbookiem:

- zabezpieczyć oryginalną wiadomość wraz z pełnymi nagłówkami;
- sprawdzić, czy wiadomość trafiła do innych użytkowników;
- wyszukać powiązane wiadomości i artefakty w systemie pocztowym;
- zweryfikować dostępne logi logowania, SIEM i EDR;
- zgłosić potrzebę kwarantanny wiadomości lub blokady złośliwych wskaźników;
- przekazać L2 konkretne rekomendacje dotyczące dalszych działań.

Jeżeli doszło do podania danych logowania, L2 może potrzebować unieważnienia aktywnych sesji, resetu hasła i sprawdzenia logowań. Jeśli uruchomiono malware, może być konieczna izolacja urządzenia i analiza endpointu.

Nie wykonuję jednak samodzielnie działań wykraczających poza moje uprawnienia. W SOC równie ważne jak szybka reakcja jest zachowanie właściwej procedury.

---

## 8. Wzór krótkiego raportu z analizy / eskalacji (L1 → L2)

Raport powinien być przede wszystkim konkretny. Osoba przejmująca zgłoszenie nie powinna musieć ponownie analizować całej wiadomości, żeby dowiedzieć się, co już zostało sprawdzone.

Poniższy szablon zawiera najważniejsze informacje, które warto przekazać dalej.

```text
Tytuł:
[TP / FP / BTP] [Priorytet: Niski / Średni / Wysoki / Krytyczny]
Phishing — [krótki temat wiadomości]

Data i godzina zgłoszenia:
[YYYY-MM-DD HH:MM UTC / CET]

1. Podsumowanie:
[1–2 zdania: kto wysłał wiadomość, do kogo,
co wzbudziło podejrzenia i jaki był wynik analizy.]

2. Dane wiadomości:
- From:
- Reply-To:
- Return-Path:
- Odbiorca / liczba odbiorców:
- Subject:
- Date:
- Message-ID:
- Sender IP / infrastruktura pośrednicząca:
- SPF:
- DKIM:
- DMARC:

3. IoC (wskaźniki kompromitacji):
- URL / domena:
- IP:
- Adres e-mail:
- Załącznik (nazwa / rzeczywisty typ / SHA-256):
- Wyniki analizy (VT / urlscan / sandbox):

4. Interakcja użytkownika:
- Otworzył wiadomość: [TAK / NIE / NIEUSTALONE]
- Kliknął link: [TAK / NIE / NIEUSTALONE]
- Podał dane logowania: [TAK / NIE / NIEUSTALONE]
- Otworzył / uruchomił załącznik: [TAK / NIE / NIEUSTALONE]
- Dodatkowe obserwacje z EDR / SIEM:

5. Werdykt i podjęte działania:
- Werdykt: [FP / BTP / TP]
- Priorytet: [Niski / Średni / Wysoki / Krytyczny]
- Status kompromitacji: [Brak / Podejrzenie / Potwierdzona / Nieustalone]
- Wykonane czynności L1:
- Powód eskalacji:

6. Rekomendacje dla L2:
- [Np. przesz
```
---

> **Nota o repozytorium:** Treści merytoryczne powstały na podstawie moich własnych notatek i laboratoriów edukacyjnych (m.in. ścieżki TryHackMe). Narzędzia AI wykorzystałem pomocniczo do redakcji językowej, poprawy interpunkcji, ujednolicenia struktury oraz formatowania w Markdownie.
