# TLS Certificate Checker (C#)

[![CI](https://github.com/juanloiola/tls-certificate-checker-csharp/actions/workflows/ci.yml/badge.svg)](https://github.com/juanloiola/tls-certificate-checker-csharp/actions/workflows/ci.yml)

> Projeto de estudo de redes/cibersegurança defensiva, construído para
> praticar TLS e C#/.NET. Não é uma ferramenta profissional de monitoramento.

Verifica o certificado TLS de uma lista de hosts: conecta, faz o handshake,
lê emissor e validade do certificado, calcula os dias restantes e alerta se
estiver **expirado** ou vencendo em **menos de 30 dias**. Certificado vencido
derruba site e serviço sem aviso — conferir antes é tarefa clássica de
infra/suporte.

## Como executar

Requer .NET SDK 8.

```bash
dotnet run -- hosts-exemplo.txt
```

Formato do arquivo (um host por linha, `#` comenta, porta opcional):

```text
github.com
www.google.com
expired.badssl.com
```

Saída no console (valores variam com o tempo) e em `resultado.csv`:

```text
github.com:443  vence em 74 dia(s) (2027-03-13)  OK
www.google.com:443  vence em 51 dia(s) (2027-02-18)  OK
expired.badssl.com:443  vence em -900 dia(s) (2024-07-12)  EXPIRADO  ⚠️
Resultado salvo em resultado.csv
```

O `expired.badssl.com` é um site público feito para testes, com certificado
expirado de propósito — ele entra no exemplo para o alerta aparecer. Host
fora do ar ou sem TLS vira uma linha `ERRO: ...` no relatório, sem derrubar
a checagem dos outros. Cada host tem timeout de 5 segundos.

## Detalhe importante de segurança

Para conseguir **inspecionar** um certificado expirado, o programa aceita a
conexão mesmo com erro de validação e registra o erro no status. Isso é o
que ferramentas de monitoramento fazem, mas **nunca** deve ser feito num
cliente real que troca dados com o servidor: aceitar qualquer certificado
anula a proteção do TLS contra interceptação (man-in-the-middle).

## O que pratiquei

- Handshake TLS com `TcpClient` + `SslStream` e leitura do certificado com
  `X509Certificate2` (emissor, `NotBefore`, `NotAfter`)
- `async`/`await` com timeout por host (`Task.WhenAny` + `Task.Delay`)
- Tratamento de erros de rede/TLS sem interromper o lote
- Saída em console e CSV, com escape de campos que contêm vírgula

## Próximos passos

- [ ] Rodar as checagens em paralelo com limite de concorrência
- [ ] Histórico em SQLite e alerta (e-mail/Telegram) ao cruzar 30 dias
- [ ] Testes unitários do parser de entrada e do cálculo de dias
