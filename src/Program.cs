using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;

namespace TlsCertificateChecker
{
    /// <summary>
    /// Projeto de estudo (redes/cibersegurança defensiva): verifica o
    /// certificado TLS de uma lista de hosts e alerta vencimento próximo.
    ///
    /// Uso: dotnet run -- hosts-exemplo.txt
    /// Cada linha: host ou host:porta (porta padrão 443).
    /// Linhas vazias e começando com # são ignoradas.
    /// Saída: console + resultado.csv.
    /// </summary>
    internal static class Program
    {
        private const int TimeoutMs = 5000;
        private const int PortaPadrao = 443;
        private const int AlertaDias = 30;

        private static async Task<int> Main(string[] args)
        {
            if (args.Length != 1)
            {
                Console.WriteLine("Uso: TlsCertificateChecker <hosts.txt>");
                return 1;
            }

            var linhas = new List<string>
            {
                "host,porta,emissor,valido_de,valido_ate,dias_restantes,status"
            };

            foreach (var linha in File.ReadAllLines(args[0]))
            {
                var entrada = linha.Trim();
                if (entrada.Length == 0 || entrada.StartsWith("#"))
                    continue;

                var (host, porta) = ParseEntrada(entrada);
                var resultado = await VerificarAsync(host, porta);
                Console.WriteLine(resultado.ResumoConsole());
                linhas.Add(resultado.ParaCsv());
            }

            File.WriteAllLines("resultado.csv", linhas);
            Console.WriteLine("Resultado salvo em resultado.csv");
            return 0;
        }

        internal static (string Host, int Porta) ParseEntrada(string entrada)
        {
            var partes = entrada.Split(':');
            if (partes.Length == 2 && int.TryParse(partes[1], out var porta))
                return (partes[0].Trim(), porta);
            return (entrada, PortaPadrao);
        }

        private static async Task<Resultado> VerificarAsync(
            string host, int porta)
        {
            // Guardamos os erros de validação em vez de recusar a conexão:
            // o objetivo é INSPECIONAR o certificado (inclusive expirado),
            // como faz uma ferramenta de monitoramento. Nunca faça isso num
            // cliente real que troca dados com o servidor.
            var errosValidacao = SslPolicyErrors.None;
            try
            {
                using var tcp = new TcpClient();
                var conexao = tcp.ConnectAsync(host, porta);
                if (await Task.WhenAny(conexao, Task.Delay(TimeoutMs))
                        != conexao)
                    return Resultado.Erro(host, porta, "timeout na conexão");
                await conexao; // propaga erro de conexão, se houve

                using var ssl = new SslStream(
                    tcp.GetStream(), false,
                    (remetente, certificado, cadeia, erros) =>
                    {
                        errosValidacao = erros;
                        return true; // só para inspeção; ver comentário acima
                    });

                var autenticacao = ssl.AuthenticateAsClientAsync(host);
                if (await Task.WhenAny(autenticacao, Task.Delay(TimeoutMs))
                        != autenticacao)
                    return Resultado.Erro(host, porta, "timeout no TLS");
                await autenticacao;

                if (ssl.RemoteCertificate == null)
                    return Resultado.Erro(host, porta,
                        "servidor não apresentou certificado");

                using var certificado =
                    new X509Certificate2(ssl.RemoteCertificate);
                var dias = (int)Math.Floor(
                    (certificado.NotAfter - DateTime.Now).TotalDays);

                string status;
                if (dias < 0)
                    status = "EXPIRADO";
                else if (dias < AlertaDias)
                    status = "VENCE EM BREVE";
                else if (errosValidacao != SslPolicyErrors.None)
                    status = "ERRO DE VALIDAÇÃO: " + errosValidacao;
                else
                    status = "OK";

                return new Resultado
                {
                    Host = host,
                    Porta = porta,
                    Emissor = certificado.Issuer,
                    ValidoDe = certificado.NotBefore,
                    ValidoAte = certificado.NotAfter,
                    DiasRestantes = dias,
                    Status = status,
                };
            }
            catch (Exception ex) when (ex is SocketException
                                       || ex is AuthenticationException
                                       || ex is IOException)
            {
                // Um host fora do ar não pode derrubar a checagem dos outros.
                return Resultado.Erro(host, porta, ex.Message);
            }
        }

        private sealed class Resultado
        {
            public string Host { get; set; }
            public int Porta { get; set; }
            public string Emissor { get; set; }
            public DateTime? ValidoDe { get; set; }
            public DateTime? ValidoAte { get; set; }
            public int? DiasRestantes { get; set; }
            public string Status { get; set; }

            public static Resultado Erro(string host, int porta, string msg)
            {
                return new Resultado
                {
                    Host = host,
                    Porta = porta,
                    Emissor = "",
                    Status = "ERRO: " + msg,
                };
            }

            public string ResumoConsole()
            {
                if (!DiasRestantes.HasValue)
                    return $"{Host}:{Porta}  {Status}";
                var alerta = Status == "OK" ? "" : "  ⚠️";
                return $"{Host}:{Porta}  vence em {DiasRestantes} dia(s) "
                       + $"({ValidoAte:yyyy-MM-dd})  {Status}{alerta}";
            }

            public string ParaCsv()
            {
                return string.Join(",",
                    Host,
                    Porta.ToString(),
                    Csv(Emissor),
                    ValidoDe?.ToString("yyyy-MM-dd") ?? "",
                    ValidoAte?.ToString("yyyy-MM-dd") ?? "",
                    DiasRestantes?.ToString() ?? "",
                    Csv(Status));
            }

            // Campo entre aspas, escapando aspas internas (emissor tem vírgulas).
            private static string Csv(string valor)
            {
                return "\"" + (valor ?? "").Replace("\"", "\"\"") + "\"";
            }
        }
    }
}
