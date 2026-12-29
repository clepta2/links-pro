# links-pro

Encurtador de links em Cloudflare Workers, com os links gravados em KV.
Cria link curto com código gerado ou apelido, validade de 1 a 365 dias,
página de prévia do destino e redirecionamento pelo código.

Base: `https://links-pro-api.lukbras847.workers.dev`

## Rotas

- `GET /health` — saúde e versão
- `POST /api/links` — cria link curto (`{url, alias?, expiresInDays?}`)
- `GET /api/links/{code}` — metadados e destino do link
- `GET /preview/{code}` — prévia do destino para conferir antes de seguir
- `GET /{code}` — redireciona para o destino
- `GET /fontes` — fontes e regras de aceitação
- `GET /openapi.json` — OpenAPI

## Uso

Sem chave. Leitura pública; a criação é o `POST /api/links` acima.
Não apaga nem edita link pela rota pública: DELETE responde 405, e os
demais métodos fora da rota respondem 405.
Cotas: 60 requisições por minuto por IP; criação limitada a 20 por dia
por IP e 500 por dia no total.

## Código

`worker.js` é o código vivo do worker `links-pro-api` (conta lukbras847),
gravado em 2026-12-28 a partir da versão `cb8d7a4d` (deployment `d1a2cfb8`)
publicada na Cloudflare.
