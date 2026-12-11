# DNight Store na Vercel

- Site e funções: **Vercel** · Dados (produtos, pedidos, fotos, suporte, campanhas): **Firestore** · Arquivos dos jogos: **Vercel Blob**
- Pix: **Mercado Pago** · Contas dos clientes: **Firebase Authentication** (e-mail/senha e Google) · E-mails: **Gmail (SMTP)** ou **Resend**

## O que tem na loja
- Catálogo com **promoções** (preço riscado, % de desconto, contagem regressiva), selos de **Novo** e **Atualizado**, seção **Ofertas**.
- Compra por Pix com entrega automática e **e-mail de pagamento confirmado**.
- **Chat de suporte** (visitante ou cliente logado). A resposta aparece no chat e também chega por e-mail.
- Login com e-mail e senha ou **com Google**.
- O download sempre entrega o **arquivo/link atual** do produto: se você trocar o arquivo, quem já comprou baixa a versão nova.
- **Avaliações privadas**: só quem comprou avalia (nota de 1 a 5 e opinião), e só o admin vê. O cliente pode editar a própria avaliação e vê a sua resposta em Minhas compras.

## O que tem no admin (`/admin.html`)
- **Painel** com gráficos: receita (atual × período anterior), pedidos por status, conversão do Pix, produtos e categorias que mais vendem, horário e dia da semana, novos clientes e **alertas de queda**.
- **Rastrear pedido** por código, e-mail ou ID do Mercado Pago: quem pagou o Pix (nome, e-mail, banco, titular, CPF mascarado), a conta usada (incluindo o e-mail do Google), IP e navegador, downloads feitos e histórico do cliente.
- **Avaliações**: nota média, distribuição, notas por produto, filtros (novas, ruins, sem resposta) e resposta ao comprador por e-mail.
- **Suporte**: conversas, respostas rápidas, marcar como resolvida, contador de mensagens novas.
- **E-mails e promoções**: avisos de produto novo, promoção e produto atualizado (automáticos ao salvar o produto) e campanhas livres, com histórico e progresso.

## 1. Firebase (uma vez)
1. console.firebase.google.com → projeto **dnightstore** → **Firestore Database → Criar banco de dados**
   (modo de produção, local `southamerica-east1 (São Paulo)`).
2. **Authentication → Método de login → E-mail/senha → Ativar**.
3. (Opcional, login com Google) **Authentication → Método de login → Google → Ativar**. Abra o Google e copie o
   **ID do cliente da Web** (em "Configuração do SDK da Web"). Ele vai na variável `GOOGLE_CLIENT_ID`.
   Em **Authentication → Configurações → Domínios autorizados**, adicione o domínio da loja (ex.: `sua-loja.vercel.app`).
   No Google Cloud Console → APIs e serviços → Credenciais → esse cliente OAuth, adicione o domínio em **Origens JavaScript autorizadas**.

## 2. Vercel: variáveis de ambiente
Em **Settings → Environment Variables**, cadastre:

| Variável | Para quê |
|---|---|
| `MERCADOPAGO_ACCESS_TOKEN` | Access Token de produção do Mercado Pago |
| `FIREBASE_SERVICE_ACCOUNT` | Conteúdo do `.json` da conta de serviço do Firebase |
| `FIREBASE_API_KEY` | Chave de API da Web do Firebase |
| `ADMIN_PASSWORD` | Senha do painel admin |
| `BLOB_READ_WRITE_TOKEN` | Criado sozinho ao conectar o Vercel Blob |
| `PIX_MINUTOS` | Opcional, padrão 60 |
| `PUBLIC_URL` | Opcional: endereço da loja (ex.: `https://dnightstore.com.br`) |
| `GOOGLE_CLIENT_ID` | Opcional: ativa o botão "Continuar com Google" |
| `ADMIN_EMAIL` | Opcional: recebe aviso de cada mensagem nova no suporte |

**E-mails** (escolha uma opção):
- **Gmail**: `SMTP_HOST=smtp.gmail.com`, `SMTP_PORT=465`, `SMTP_USER=seuemail@gmail.com`, `SMTP_PASS=` senha de app
  (myaccount.google.com → Segurança → Verificação em duas etapas → Senhas de app). O Gmail envia até ~500 e-mails por dia.
- **Resend** (para muitos clientes): `RESEND_API_KEY` e `EMAIL_FROM=DNight Store <loja@seudominio.com>` com o domínio verificado no Resend.

Depois de mudar variáveis: **Deployments → ⋯ → Redeploy**.

**Não troque o projeto do Firebase nem apague as variáveis**: é isso que mantém contas, produtos e pedidos.

## Atualizar o site sem perder nada
Basta enviar os arquivos novos para o GitHub: a Vercel publica a nova versão sozinha.
Contas (Firebase Authentication), produtos, pedidos e suporte (Firestore) e arquivos dos jogos (Vercel Blob) ficam fora do código e **não são apagados** por uma atualização.

## Vercel Blob (arquivos dos jogos)
No projeto: **Storage → Create → Blob** → acesso **Public** → marque
**"Add a read-write token env var to this connection"** → Create → **Redeploy**.

## Rodar no computador (opcional)
Copie `.env.exemplo` para `.env`, preencha e rode `npm install` e depois `node server.js` (Node 20 ou mais novo).
