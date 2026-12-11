# EIDVirtual provisioning library

Prebuilt from the EIDVirtual repository (project `EIDVirtualProvision`), whose source does not enter this repository.

- `eidvprov.h`: C API. A GIDS or PIV card in memory, PIV keys and certificates provisioned by APDU, the inbox smart card stack of the process routed to it, the container written for a USB key.
- `<platform>\<configuration>\EIDVirtualProvision.lib`: static library (GIDS and PIV applets, Java Card runtime, container format, stack hook), `/MT` or `/MTd`, without LTCG.

Rebuild from an EIDVirtual checkout next to this repository:

```
powershell -File EIDVirtualProvision\Build-ForNeversKey.ps1
```

Current build: EIDVirtual branch `neverskey-piv` at `cf1624a` (provisioning library on top of `main` `b608b68`, with the PIV applet).
