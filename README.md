# halvors-dag

Veggdashboard (1080×1920, stående) som kjører i Fully Kiosk på en Android TV-boks.

- `index.html` – selve siden. Henter vær og farevarsler fra MET og togavganger fra Entur direkte.
- `data.enc.json` – kalenderdata (matplan, trening, jobb, fokusblokker), kryptert med AES-GCM. Oppdateres automatisk to ganger i døgnet.
- `tools/publiser.py` – validerer og krypterer data før push.

Nøkkelen ligger bare i lenken (`#k=…`) og blir aldri sendt til serveren.
