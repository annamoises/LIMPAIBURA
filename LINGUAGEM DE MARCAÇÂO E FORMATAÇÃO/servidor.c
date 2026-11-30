/* LimpaIbura - servidor do site + cadastro (RF1.1) em C puro
   - Entrega as páginas do site (HTML, CSS, imagens) da pasta onde for executado
   - Recebe o formulário de cadastro em POST /api/cadastro
   - Segue o fluxograma "Cadastro de Cidadão": nome, tipo de contato (e-mail ou
     telefone), contato sem repetição, endereço (CEP opcional) e notificações
   - Grava em usuarios.csv (separador ;) e guarda a senha como hash SHA-256 com sal

   Coloque este arquivo na MESMA pasta do cadastro.html / index.html.
   Linux/Mac/WSL/MSYS2 UCRT64:  gcc servidor.c -o servidor -lws2_32   (Windows)
                                 gcc servidor.c -o servidor            (Linux/Mac)
   Rodar dentro da pasta do site e abrir http://localhost:8000          */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>

#ifdef _WIN32
  #include <winsock2.h>
  typedef int socklen_t;
  #define fechar closesocket
  #define comparar_ci _strnicmp
#else
  #include <sys/socket.h>
  #include <netinet/in.h>
  #include <unistd.h>
  #include <strings.h>
  #define fechar close
  #define comparar_ci strncasecmp
#endif

#define PORTA 8000
#define ARQUIVO "usuarios.csv"
#define CABECALHO "id;nome;tipo;contato;cep;rua;bairro;cidade;numero;complemento;notifica;sal;hash\n"
#define TAM_REQ 16384

typedef struct {
    int id;
    char nome[80];
    char tipo[10];        /* "email" ou "telefone" */
    char contato[80];
    char cep[12];
    char rua[100];
    char bairro[60];
    char cidade[60];
    char numero[12];
    char complemento[60];
    char notifica;        /* 's' ou 'n' */
    char sal[17];
    char hash[65];
} Usuario;

/* ---------- SHA-256 (para não guardar a senha em texto puro) ---------- */

static const unsigned int K[64] = {
 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
 0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
 0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
 0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2 };

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_hex(const char *txt, char out[65]) {
    unsigned char msg[512];
    size_t n = strlen(txt);
    if (n > 200) n = 200;
    memcpy(msg, txt, n);
    msg[n] = 0x80;
    size_t tot = ((n + 9 + 63) / 64) * 64;
    memset(msg + n + 1, 0, tot - n - 1);
    unsigned long long bits = (unsigned long long)n * 8;
    for (int i = 0; i < 8; i++) msg[tot - 1 - i] = (unsigned char)(bits >> (8 * i));

    unsigned int h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                         0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    for (size_t off = 0; off < tot; off += 64) {
        unsigned int w[64];
        for (int i = 0; i < 16; i++)
            w[i] = ((unsigned)msg[off+4*i] << 24) | ((unsigned)msg[off+4*i+1] << 16) |
                   ((unsigned)msg[off+4*i+2] << 8) | (unsigned)msg[off+4*i+3];
        for (int i = 16; i < 64; i++) {
            unsigned int s0 = ROR(w[i-15],7) ^ ROR(w[i-15],18) ^ (w[i-15] >> 3);
            unsigned int s1 = ROR(w[i-2],17) ^ ROR(w[i-2],19) ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        unsigned int a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for (int i = 0; i < 64; i++) {
            unsigned int S1 = ROR(e,6) ^ ROR(e,11) ^ ROR(e,25);
            unsigned int ch = (e & f) ^ (~e & g);
            unsigned int t1 = hh + S1 + ch + K[i] + w[i];
            unsigned int S0 = ROR(a,2) ^ ROR(a,13) ^ ROR(a,22);
            unsigned int mj = (a & b) ^ (a & c) ^ (b & c);
            unsigned int t2 = S0 + mj;
            hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    }
    for (int i = 0; i < 8; i++) sprintf(out + 8 * i, "%08x", h[i]);
}

/* ---------- envio de respostas ---------- */

static void enviar_tudo(int cli, const char *dados, size_t tam) {
    size_t enviado = 0;
    while (enviado < tam) {
        int n = send(cli, dados + enviado, (int)(tam - enviado), 0);
        if (n <= 0) return;
        enviado += n;
    }
}

static void enviar(int cli, int codigo, const char *status, const char *tipo,
                   const char *corpo, size_t tam) {
    char cab[256];
    int n = snprintf(cab, sizeof cab,
        "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
        codigo, status, tipo, tam);
    enviar_tudo(cli, cab, n);
    if (tam) enviar_tudo(cli, corpo, tam);
}

/* página simples de erro, com o visual do LimpaIbura */
static void pagina_erro(int cli, int codigo, const char *status, const char *msg) {
    char html[1024];
    int n = snprintf(html, sizeof html,
        "<!DOCTYPE html><html lang=\"pt-br\"><head><meta charset=\"UTF-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        "<title>LimpaIbura</title></head>"
        "<body style=\"font-family:system-ui,Arial,sans-serif;background:#F7FAF8;color:#1E2A2E;"
        "display:flex;justify-content:center;padding:40px 16px\">"
        "<div style=\"max-width:420px;background:#fff;border:1px solid #D5DEDB;"
        "border-top:6px solid #C62828;border-radius:16px;padding:24px\">"
        "<h2 style=\"margin-top:0\">Não foi possível concluir</h2><p>%s</p>"
        "<a href=\"/cadastro.html\" style=\"color:#1F7A4D;font-weight:700\">Voltar ao cadastro</a>"
        "</div></body></html>", msg);
    enviar(cli, codigo, status, "text/html; charset=utf-8", html, n);
}

/* ---------- utilidades ---------- */

static int pegar_campo(const char *corpo, const char *chave, char *dest, size_t tam) {
    size_t kl = strlen(chave);
    const char *p = corpo;
    while (p && *p) {
        if (strncmp(p, chave, kl) == 0 && p[kl] == '=') {
            p += kl + 1;
            size_t i = 0;
            while (*p && *p != '&' && i < tam - 1) {
                if (*p == '+') dest[i++] = ' ';
                else if (*p == '%' && isxdigit((unsigned char)p[1]) && isxdigit((unsigned char)p[2])) {
                    char hex[3] = { p[1], p[2], 0 };
                    dest[i++] = (char)strtol(hex, NULL, 16);
                    p += 2;
                } else dest[i++] = *p;
                p++;
            }
            dest[i] = '\0';
            return 1;
        }
        p = strchr(p, '&');
        if (p) p++;
    }
    dest[0] = '\0';
    return 0;
}

static void aparar(char *s) {
    size_t n = strlen(s), ini = 0;
    while (n > 0 && isspace((unsigned char)s[n - 1])) s[--n] = '\0';
    while (s[ini] && isspace((unsigned char)s[ini])) ini++;
    if (ini) memmove(s, s + ini, strlen(s + ini) + 1);
}

static int contato_valido(const char *c, const char *tipo) {
    if (strcmp(tipo, "telefone") == 0) {      /* 10 ou 11 dígitos (com DDD) */
        int d = 0;
        for (; *c; c++) {
            if (isdigit((unsigned char)*c)) d++;
            else if (!strchr(" ()-+", *c)) return 0;
        }
        return d == 10 || d == 11;
    }
    const char *arroba = strchr(c, '@');      /* e-mail simples */
    if (!arroba) return 0;
    const char *ponto = strrchr(arroba, '.');
    return arroba != c && ponto && ponto > arroba + 1 && ponto[1] && !strchr(c, ' ');
}

static void somente_digitos(char *s) {
    char *o = s;
    for (; *s; s++) if (isdigit((unsigned char)*s)) *o++ = *s;
    *o = '\0';
}

/* o separador do CSV é ";" — troca quebras de linha e ";" por espaço e
   neutraliza fórmulas (=, +, -, @) caso alguém abra o arquivo no Excel */
static void limpar_csv(char *s) {
    for (char *p = s; *p; p++)
        if (*p == ';' || *p == '\n' || *p == '\r') *p = ' ';
    if (s[0] && strchr("=+-@", s[0])) s[0] = ' ';
    aparar(s);
}

/* devolve o campo de número n (0 = primeiro) de uma linha do CSV */
static int campo_csv(const char *linha, int n, char *dest, size_t tam) {
    const char *p = linha;
    for (int i = 0; i < n; i++) { p = strchr(p, ';'); if (!p) return 0; p++; }
    size_t k = 0;
    while (*p && *p != ';' && *p != '\n' && *p != '\r' && k < tam - 1) dest[k++] = *p++;
    dest[k] = '\0';
    return 1;
}

/* percorre o CSV: acha o maior ID e diz se o contato já está cadastrado */
static int varrer_csv(const char *contato, int *ultimo_id) {
    char linha[1024], campo[128];
    int achou = 0;
    *ultimo_id = 0;
    FILE *f = fopen(ARQUIVO, "r");
    if (!f) return 0;
    while (fgets(linha, sizeof linha, f)) {
        if (campo_csv(linha, 0, campo, sizeof campo) && atoi(campo) > *ultimo_id)
            *ultimo_id = atoi(campo);
        if (campo_csv(linha, 3, campo, sizeof campo) && strcmp(campo, contato) == 0)
            achou = 1;
    }
    fclose(f);
    return achou;
}

/* ---------- arquivos do site ---------- */

static const char *tipo_mime(const char *caminho) {
    const char *ext = strrchr(caminho, '.');
    if (!ext) return NULL;
    if (!strcmp(ext, ".html")) return "text/html; charset=utf-8";
    if (!strcmp(ext, ".css"))  return "text/css; charset=utf-8";
    if (!strcmp(ext, ".js"))   return "application/javascript; charset=utf-8";
    if (!strcmp(ext, ".png"))  return "image/png";
    if (!strcmp(ext, ".jpg") || !strcmp(ext, ".jpeg")) return "image/jpeg";
    if (!strcmp(ext, ".svg"))  return "image/svg+xml";
    if (!strcmp(ext, ".webp")) return "image/webp";
    if (!strcmp(ext, ".ico"))  return "image/x-icon";
    return NULL;  /* qualquer outro tipo (.c, .dat, .exe...) NÃO é entregue */
}

static void rota_arquivo(int cli, char *caminho) {
    char *q = strchr(caminho, '?');
    if (q) *q = '\0';
    if (strcmp(caminho, "/") == 0) strcpy(caminho, "/index.html");

    const char *mime = tipo_mime(caminho);
    if (caminho[0] != '/' || strstr(caminho, "..") || strchr(caminho, '\\') || !mime) {
        pagina_erro(cli, 404, "Not Found", "Página não encontrada."); return;
    }
    char local[256];
    snprintf(local, sizeof local, ".%s", caminho);
    FILE *f = fopen(local, "rb");
    if (!f) { pagina_erro(cli, 404, "Not Found", "Página não encontrada."); return; }
    fseek(f, 0, SEEK_END);
    long tam = ftell(f);
    rewind(f);
    char *buf = malloc(tam > 0 ? tam : 1);
    size_t lido = fread(buf, 1, tam, f);
    fclose(f);
    enviar(cli, 200, "OK", mime, buf, lido);
    free(buf);
}

/* ---------- cadastro (segue o fluxograma "Cadastro de Cidadão") ---------- */

static void rota_cadastro(int cli, const char *corpo) {
    Usuario u;
    char senha[100], confirmar[100], termos[8], autoriza[8];
    memset(&u, 0, sizeof u);

    /* Etapas 1 a 5: nome, tipo, contato, endereço, notificações */
    pegar_campo(corpo, "nome", u.nome, sizeof u.nome);
    pegar_campo(corpo, "tipo", u.tipo, sizeof u.tipo);
    pegar_campo(corpo, "contato", u.contato, sizeof u.contato);
    pegar_campo(corpo, "cep", u.cep, sizeof u.cep);
    pegar_campo(corpo, "rua", u.rua, sizeof u.rua);
    pegar_campo(corpo, "bairro", u.bairro, sizeof u.bairro);
    pegar_campo(corpo, "cidade", u.cidade, sizeof u.cidade);
    pegar_campo(corpo, "numero", u.numero, sizeof u.numero);
    pegar_campo(corpo, "complemento", u.complemento, sizeof u.complemento);
    pegar_campo(corpo, "senha", senha, sizeof senha);
    pegar_campo(corpo, "confirmar", confirmar, sizeof confirmar);
    pegar_campo(corpo, "termos", termos, sizeof termos);
    pegar_campo(corpo, "autoriza", autoriza, sizeof autoriza);

    limpar_csv(u.nome); limpar_csv(u.tipo); limpar_csv(u.contato); limpar_csv(u.cep);
    limpar_csv(u.rua); limpar_csv(u.bairro); limpar_csv(u.cidade);
    limpar_csv(u.numero); limpar_csv(u.complemento);
    if (strcmp(u.tipo, "telefone") != 0) strcpy(u.tipo, "email");
    u.notifica = (strcmp(autoriza, "1") == 0) ? 's' : 'n';

    if (strlen(u.nome) < 3)
        { pagina_erro(cli, 400, "Bad Request", "Informe o nome completo."); return; }
    if (!contato_valido(u.contato, u.tipo)) {
        pagina_erro(cli, 400, "Bad Request", strcmp(u.tipo, "telefone") == 0
            ? "Informe um telefone válido, com DDD." : "Informe um e-mail válido.");
        return;
    }
    if (strcmp(u.tipo, "telefone") == 0) somente_digitos(u.contato);
    else for (char *p = u.contato; *p; p++) *p = (char)tolower((unsigned char)*p);

    if (u.cep[0]) {
        somente_digitos(u.cep);
        if (strlen(u.cep) != 8)
            { pagina_erro(cli, 400, "Bad Request", "O CEP deve ter 8 números."); return; }
    }
    if (!u.rua[0] || !u.numero[0] || !u.bairro[0] || !u.cidade[0])
        { pagina_erro(cli, 400, "Bad Request", "Preencha rua, número, bairro e cidade."); return; }
    if (strlen(senha) < 8)
        { pagina_erro(cli, 400, "Bad Request", "A senha precisa ter pelo menos 8 caracteres."); return; }
    if (strcmp(senha, confirmar) != 0)
        { pagina_erro(cli, 400, "Bad Request", "As senhas não são iguais."); return; }
    if (termos[0] == '\0')
        { pagina_erro(cli, 400, "Bad Request", "É preciso aceitar os Termos de uso."); return; }

    /* "Contato já cadastrado?" */
    int ultimo;
    if (varrer_csv(u.contato, &ultimo))
        { pagina_erro(cli, 409, "Conflict", "Este contato já está cadastrado."); return; }

    /* sal aleatório + hash da senha */
    for (int i = 0; i < 16; i++) u.sal[i] = "0123456789abcdef"[rand() % 16];
    u.sal[16] = '\0';
    char junto[200];
    snprintf(junto, sizeof junto, "%s%s", u.sal, senha);
    sha256_hex(junto, u.hash);
    memset(senha, 0, sizeof senha);
    memset(confirmar, 0, sizeof confirmar);

    /* "Gerar ID e gravar struct em usuarios.csv" */
    u.id = ultimo + 1;
    FILE *teste = fopen(ARQUIVO, "r");
    int arquivo_novo = (teste == NULL);
    if (teste) fclose(teste);
    FILE *f = fopen(ARQUIVO, "a");
    if (!f) { pagina_erro(cli, 500, "Error", "Falha ao gravar o cadastro."); return; }
    if (arquivo_novo) fputs(CABECALHO, f);
    fprintf(f, "%d;%s;%s;%s;%s;%s;%s;%s;%s;%s;%c;%s;%s\n", u.id, u.nome, u.tipo,
            u.contato, u.cep, u.rua, u.bairro, u.cidade, u.numero, u.complemento,
            u.notifica, u.sal, u.hash);
    fclose(f);

    const char *r = "HTTP/1.1 303 See Other\r\nLocation: /login.html\r\n"
                    "Content-Length: 0\r\nConnection: close\r\n\r\n";
    enviar_tudo(cli, r, strlen(r));
}

/* ---------- servidor ---------- */

static void atender(int cli) {
    char req[TAM_REQ + 1];
    int total = 0, fim_cab = -1, tam_corpo = 0;

    while (total < TAM_REQ) {
        int n = recv(cli, req + total, TAM_REQ - total, 0);
        if (n <= 0) break;
        total += n;
        req[total] = '\0';
        if (fim_cab < 0) {
            char *sep = strstr(req, "\r\n\r\n");
            if (sep) {
                fim_cab = (int)(sep - req) + 4;
                for (char *p = req; p < sep; p++)
                    if (comparar_ci(p, "Content-Length:", 15) == 0) { tam_corpo = atoi(p + 15); break; }
            }
        }
        if (fim_cab >= 0 && total >= fim_cab + tam_corpo) break;
    }
    if (fim_cab < 0) return;

    char metodo[8] = "", caminho[256] = "";
    sscanf(req, "%7s %255s", metodo, caminho);

    if (strcmp(metodo, "GET") == 0)
        rota_arquivo(cli, caminho);
    else if (strcmp(metodo, "POST") == 0 && strcmp(caminho, "/api/cadastro") == 0)
        rota_cadastro(cli, req + fim_cab);
    else
        pagina_erro(cli, 404, "Not Found", "Página não encontrada.");
}

int main(void) {
#ifdef _WIN32
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
    srand((unsigned)time(NULL));
    int srv = (int)socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof opt);

    struct sockaddr_in end;
    memset(&end, 0, sizeof end);
    end.sin_family = AF_INET;
    end.sin_addr.s_addr = htonl(INADDR_ANY);
    end.sin_port = htons(PORTA);

    if (bind(srv, (struct sockaddr *)&end, sizeof end) < 0 || listen(srv, 10) < 0) {
        perror("Erro ao iniciar o servidor");
        return 1;
    }
    printf("LimpaIbura rodando em http://localhost:%d\n", PORTA);

    for (;;) {
        int cli = (int)accept(srv, NULL, NULL);
        if (cli < 0) continue;
        atender(cli);
        fechar(cli);
    }
}
