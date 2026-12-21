# braspag-3ds-capture

App web (Node.js + Express) para capturar `Cavv`, `Xid`, `Eci`, `Version` e `ReferenceID` da autenticação 3DS **Cielo/Braspag MPI V3** em produção, com **débito** como padrão.

Fluxo: `POST /api/init` (AUTH + INIT no back-end) -> front-end `MPI.init` -> `POST /api/enroll` -> se `Status = 2`, desafio via `MPI.challenge` e `POST /api/validate`.

O `access_token` fica somente no back-end (memória, por `sessionId`).

## Variáveis de ambiente

Veja `.env.example`. Configure `BRASPAG_EC`, `BRASPAG_MERCHANT_NAME`, `BRASPAG_MCC`, `BRASPAG_CLIENT_ID`, `BRASPAG_CLIENT_SECRET` e `BRASPAG_ENV=PRD`.

## Executar

```bash
npm install
npm start
```
