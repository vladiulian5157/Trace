#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <arpa/inet.h>
#include <sys/time.h>
#include <math.h>

#define PORT 1972
#define MAX_TTL 30
#define BUF_SIZE 1024
#define MAX_RUNS 50

int g_max_ttl = MAX_TTL;
int g_timeout = 1;
int g_mode = 0;
int client_count = 0;

pthread_mutex_t config_mutex = PTHREAD_MUTEX_INITIALIZER;

typedef struct {
    int focus_hop;
    int filter_start;
    int filter_end;
    int client_fd;
    pthread_mutex_t state_mutex;
    int refresh_active;
    char refresh_ip[64];
    int refresh_count;
    int refresh_interval;
} client_ctx_t;

unsigned short checksum(void *b, int len) {
    unsigned short *buf = b;
    unsigned int sum = 0;
    while(len > 1) { sum += *buf++; len -= 2; }
    if(len == 1) sum += *(unsigned char*)buf;
    sum = (sum >> 16) + (sum & 0xFFFF);
    sum += (sum >> 16);
    return ~sum;
}

static void send_begin(int client, const char* cmd) {
    char line[64];
    snprintf(line, sizeof(line), "BEGIN %s\n", cmd);
    send(client, line, strlen(line), 0);
}
static void send_end(int client, const char* cmd) {
    char line[64];
    snprintf(line, sizeof(line), "END %s\n", cmd);
    send(client, line, strlen(line), 0);
}
static void send_error_block(int client, const char* msg) {
    send_begin(client, "ERROR");
    send(client, msg, strlen(msg), 0);
    send_end(client, "ERROR");
}
static void send_error_with_end(int client, const char* cmd, const char* msg) {
    send_begin(client, cmd);
    send(client, msg, strlen(msg), 0);
    send_end(client, cmd);
}

void do_trace(client_ctx_t *ctx, char *dest_ip) {
    int client = ctx->client_fd;
    int rawfd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if(rawfd < 0) { send_error_block(client, "Error raw_socket_permission\n"); return; }

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    if (inet_pton(AF_INET, dest_ip, &addr.sin_addr) <= 0) {
        close(rawfd);
        send_error_block(client, "Error: invalid IP\n"); return;
    }

    struct timeval tv;
    int max_ttl;
    pthread_mutex_lock(&config_mutex);
    tv.tv_sec = g_timeout; tv.tv_usec = 0;
    max_ttl = g_max_ttl;
    pthread_mutex_unlock(&config_mutex);
    setsockopt(rawfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    char sendbuf[64], recvbuf[1500];
    struct icmphdr icmp;
    char last_ip[INET_ADDRSTRLEN] = "";
    int unstable_count = 0;

    double rtt_values[MAX_TTL+1][MAX_RUNS];
    int rtt_count[MAX_TTL+1]; memset(rtt_count,0,sizeof(rtt_count));

    for(int ttl = 1; ttl <= max_ttl; ttl++) {
        setsockopt(rawfd, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl));
        memset(&icmp, 0, sizeof(icmp));
        icmp.type = ICMP_ECHO;
        icmp.un.echo.id = htons(getpid() & 0xFFFF);
        icmp.un.echo.sequence = htons(ttl);
        icmp.checksum = checksum(&icmp, sizeof(icmp));
        memcpy(sendbuf, &icmp, sizeof(icmp));

        struct timeval t0, t1;
        gettimeofday(&t0, NULL);
        sendto(rawfd, sendbuf, sizeof(icmp), 0, (struct sockaddr*)&addr, sizeof(addr));

        struct sockaddr_in src;
        socklen_t slen = sizeof(src);
        int r = recvfrom(rawfd, recvbuf, sizeof(recvbuf), 0, (struct sockaddr*)&src, &slen);
        gettimeofday(&t1, NULL);

        if(r < 0) {
            if(g_mode != 2) {
                char out[64]; snprintf(out, sizeof(out), "TIMEOUT %d\n", ttl);
                send(client, out, strlen(out), 0);
            }
            continue;
        }

        double rtt = (t1.tv_sec - t0.tv_sec) * 1000.0 + (t1.tv_usec - t0.tv_usec) / 1000.0;
        char ipstr[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &src.sin_addr, ipstr, sizeof(ipstr));

        int skip = 0;
        pthread_mutex_lock(&ctx->state_mutex);
        if (ctx->focus_hop > 0 && ttl != ctx->focus_hop) skip = 1;
        if (ctx->filter_start > 0 && (ttl < ctx->filter_start || ttl > ctx->filter_end)) skip = 1;
        pthread_mutex_unlock(&ctx->state_mutex);
        if (skip) continue;

        struct iphdr *ip = (struct iphdr*)recvbuf;
        int iphdrlen = ip->ihl << 2;
        struct icmphdr *ricmp = (struct icmphdr*)(recvbuf + iphdrlen);

        char out[128];
        pthread_mutex_lock(&ctx->state_mutex);
        if (ctx->focus_hop > 0)
            snprintf(out, sizeof(out), "FOCUS hop %d: %s %.2fms\n", ttl, ipstr, rtt);
        else if (ctx->filter_start > 0)
            snprintf(out, sizeof(out), "FILTER hop %d: %s %.2fms\n", ttl, ipstr, rtt);
        else if(g_mode == 0)
            snprintf(out, sizeof(out), "HOP %d %s %.2fms\n", ttl, ipstr, rtt);
        else if(g_mode == 1) {
            snprintf(out, sizeof(out), "HOP %d %s %.2fms (ICMP type=%d)\n", ttl, ipstr, rtt, ricmp->type);
            if(strlen(last_ip) > 0 && strcmp(last_ip, ipstr) != 0) {
                char alert[128]; snprintf(alert, sizeof(alert), "ALERT hop %d unstable (prev=%s, now=%s)\n", ttl, last_ip, ipstr);
                send(client, alert, strlen(alert), 0);
                unstable_count++;
            }
        }
        else if(g_mode == 2) {
            if(rtt_count[ttl] < MAX_RUNS) {
                rtt_values[ttl][rtt_count[ttl]++] = rtt;
            }
        }
        pthread_mutex_unlock(&ctx->state_mutex);

        send(client, out, strlen(out), 0);
        strcpy(last_ip, ipstr);

        if(ricmp->type == ICMP_ECHOREPLY) {
            send(client, "DONE\n", 5, 0);
            break;
        }
    }

    if(g_mode == 2) {
        for(int ttl=1; ttl<=max_ttl; ttl++) {
            if(rtt_count[ttl]>0) {
                double sum=0,min=9999,max=0;
                for(int i=0;i<rtt_count[ttl];i++){ sum+=rtt_values[ttl][i]; if(rtt_values[ttl][i]<min) min=rtt_values[ttl][i]; if(rtt_values[ttl][i]>max) max=rtt_values[ttl][i]; }
                double avg=sum/rtt_count[ttl];
                char out[128]; snprintf(out,sizeof(out),"STATS hop %d avg=%.2fms min=%.2fms max=%.2fms\n",ttl,avg,min,max);
                send(client,out,strlen(out),0);
            }
        }
    }

    char summary[128]; snprintf(summary, sizeof(summary), "SUMMARY: unstable hops=%d\n", unstable_count);
    send(client, summary, strlen(summary), 0);

    close(rawfd);
}

void* refresh_worker(void* arg) {
    client_ctx_t* ctx = (client_ctx_t*)arg;
    int client = ctx->client_fd;
    int count, interval; char ip[64];

    pthread_mutex_lock(&ctx->state_mutex);
    count = ctx->refresh_count; interval = ctx->refresh_interval;
    strncpy(ip, ctx->refresh_ip, sizeof(ip)-1); ip[sizeof(ip)-1] = '\0';
    pthread_mutex_unlock(&ctx->state_mutex);

    send_begin(client, "REFRESH");
    char confirm[128];
    snprintf(confirm, sizeof(confirm), "Command REFRESH recognized: %s x%d\n", ip, count);
    send(client, confirm, strlen(confirm), 0);

    for(int i = 0; i < count; i++) {
        do_trace(ctx, ip);
        sleep(interval);
    }

    send(client, "REFRESH completed\n", 18, 0);
    send_end(client, "REFRESH");

    pthread_mutex_lock(&ctx->state_mutex);
    ctx->refresh_active = 0;
    pthread_mutex_unlock(&ctx->state_mutex);

    return NULL;
}
void* handle_client(void* arg) {
    int client = *(int*)arg;
    free(arg);

    client_ctx_t ctx;
    ctx.client_fd = client;
    pthread_mutex_init(&ctx.state_mutex, NULL);
    ctx.refresh_active = 0;
    ctx.refresh_ip[0] = '\0';
    ctx.refresh_count = 0;
    ctx.refresh_interval = 2;
    ctx.focus_hop = 0;
    ctx.filter_start = 0;
    ctx.filter_end = 0;

    char msg[BUF_SIZE];

    while(1) {
        int bytes = read(client, msg, BUF_SIZE - 1);
        if(bytes <= 0) break;
        msg[bytes] = '\0';

        printf("[server] Comanda primită: %s\n", msg);
        pthread_mutex_lock(&ctx.state_mutex);
        int busy = ctx.refresh_active;
        pthread_mutex_unlock(&ctx.state_mutex);

        if (busy && (strncmp(msg, "REFRESH", 7) == 0 || strncmp(msg, "TRACE", 5) == 0)) {
            send_error_block(client, "ERROR: REFRESH in progress\n");
            continue;
        }

        if(strncmp(msg, "TRACE", 5) == 0) {
            char ip[64];
            if (sscanf(msg, "TRACE %63s", ip) != 1) {
                send_error_with_end(client, "TRACE", "ERROR: Invalid TRACE usage. Use TRACE <IP>\n");
                continue;
            }
            send_begin(client, "TRACE");
            do_trace(&ctx, ip);
            send_end(client, "TRACE");
        }
        else if(strncmp(msg, "STATUS", 6) == 0) {
            send_begin(client, "STATUS");
            send(client, "STATUS: server ready\n", 21, 0);
            send_end(client, "STATUS");
        }
        else if(strncmp(msg, "FOCUS", 5) == 0) {
            int hop;
            if (sscanf(msg, "FOCUS %d", &hop) != 1 || hop <= 0 || hop > g_max_ttl) {
                send_error_with_end(client, "FOCUS", "ERROR: Invalid FOCUS usage. Use FOCUS <hop>\n");
                continue;
            }
            pthread_mutex_lock(&ctx.state_mutex);
            ctx.focus_hop = hop;
            ctx.filter_start = 0;
            ctx.filter_end = 0;
            pthread_mutex_unlock(&ctx.state_mutex);

            send_begin(client, "FOCUS");
            char out[128];
            snprintf(out, sizeof(out), "FOCUS: hop %d selected\n", hop);
            send(client, out, strlen(out), 0);
            send_end(client, "FOCUS");
        }
        else if(strncmp(msg, "FILTER", 6) == 0) {
            int start, end;
            if (sscanf(msg, "FILTER %d-%d", &start, &end) != 2 || start <= 0 || end < start || end > g_max_ttl) {
                send_error_with_end(client, "FILTER", "ERROR: Invalid FILTER usage. Use FILTER <start>-<end>\n");
                continue;
            }
            pthread_mutex_lock(&ctx.state_mutex);
            ctx.focus_hop = 0;
            ctx.filter_start = start;
            ctx.filter_end = end;
            pthread_mutex_unlock(&ctx.state_mutex);

            send_begin(client, "FILTER");
            char out[128];
            snprintf(out, sizeof(out), "FILTER: showing hops %d to %d\n", start, end);
            send(client, out, strlen(out), 0);
            send_end(client, "FILTER");
        }
        else if(strncmp(msg, "STOP", 4) == 0 || strncmp(msg, "EXIT", 4) == 0) {
            send_begin(client, "STOP");
            send(client, "Server closing connection\n", 27, 0);
            send_end(client, "STOP");
            break;
        }
        else if(strncmp(msg, "CONFIG", 6) == 0) {
            char param[64], value[64];
            if (sscanf(msg, "CONFIG %63s %63s", param, value) != 2) {
                send_error_with_end(client, "CONFIG", "ERROR: Invalid CONFIG usage. Use CONFIG <parameter> <value>\n");
                continue;
            }
            if(strcmp(param, "INTERVAL") == 0) {
                int v = atoi(value);
                if(v > 0) {
                    pthread_mutex_lock(&ctx.state_mutex);
                    ctx.refresh_interval = v;
                    pthread_mutex_unlock(&ctx.state_mutex);
                }
            } else {
                pthread_mutex_lock(&config_mutex);
                if(strcmp(param, "MAX_TTL") == 0) g_max_ttl = atoi(value);
                else if(strcmp(param, "TIMEOUT") == 0) g_timeout = atoi(value);
                else if(strcmp(param, "MODE") == 0) {
                    if(strcmp(value, "basic") == 0) g_mode = 0;
                    else if(strcmp(value, "verbose") == 0) g_mode = 1;
                    else if(strcmp(value, "stats") == 0) g_mode = 2;
                }
                pthread_mutex_unlock(&config_mutex);
            }
            send_begin(client, "CONFIG");
            char response[256];
            
            snprintf(response, sizeof(response), "CONFIG updated: %s = %s\n", param, value);

            send(client, response, strlen(response), 0);
            send_end(client, "CONFIG");
        }
        else if(strncmp(msg, "REFRESH", 7) == 0) {
            char ip[64]; int count;
            if (sscanf(msg, "REFRESH %63s %d", ip, &count) != 2) {
                send_error_with_end(client, "REFRESH", "ERROR: Invalid REFRESH usage. Use REFRESH <IP> <count>\n");
                continue;
            }
            pthread_mutex_lock(&ctx.state_mutex);
            if(ctx.refresh_active) {
                pthread_mutex_unlock(&ctx.state_mutex);
                send_error_with_end(client, "REFRESH", "ERROR: REFRESH already running\n");
                continue;
            }
            ctx.refresh_active = 1;
            strncpy(ctx.refresh_ip, ip, sizeof(ctx.refresh_ip)-1);
            ctx.refresh_ip[sizeof(ctx.refresh_ip)-1] = '\0';
            ctx.refresh_count = count;
            pthread_mutex_unlock(&ctx.state_mutex);

            pthread_t wtid;
            if(pthread_create(&wtid, NULL, refresh_worker, &ctx) != 0) {
                pthread_mutex_lock(&ctx.state_mutex);
                ctx.refresh_active = 0;
                pthread_mutex_unlock(&ctx.state_mutex);
                send_error_with_end(client, "REFRESH", "ERROR: Cannot start REFRESH\n");
                continue;
            }
            pthread_detach(wtid);
        }
        else if(strncmp(msg, "HELP", 4) == 0) {
            const char help[] =
                "Available commands:\n"
                "TRACE <IP> - Porneste un traceroute catre adresa IP specificata.\n"
                "REFRESH <IP> <count> - Ruleaza traceroute repetat catre IP, de <count> ori, cu pauza configurata prin INTERVAL.\n"
                "FOCUS <hop> - Afiseaza doar informatii pentru hop-ul specificat.\n"
                "FILTER <start>-<end> - Afiseaza doar informatii pentru hop-urile din intervalul dat.\n"
                "CONFIG <param> <value> - Modifica parametrii de configurare:\n"
                "       MAX_TTL   - numar maxim de hop-uri (1..64, implicit 30)\n"
                "       TIMEOUT   - timp de asteptare pe hop (0..10 secunde, implicit 1)\n"
                "       INTERVAL  - pauza intre rularile REFRESH (secunde, implicit 2)\n"
                "       MODE      - modul de afisare:\n"
                "       basic   - hop + RTT\n"
                "       verbose - hop + RTT + tip ICMP + alerte instabilitate\n"
                "       stats   - calculeaza medie/minim/maxim RTT pe hop\n"
                "STATUS - Afiseaza starea serverului.\n"
                "HELP - Afiseaza acest mesaj de ajutor.\n"
                "STOP / EXIT - Inchide conexiunea cu serverul.\n";
            send_begin(client, "HELP");
            send(client, help, strlen(help), 0);
            send_end(client, "HELP");
        }
        else {
            send_error_block(client, "ERROR invalid_command\n");
        }
    }
    printf("[server] Client deconectat\n");
    close(client);
    pthread_mutex_destroy(&ctx.state_mutex);
    return NULL;
}

int main() {
    int sd;
    struct sockaddr_in server, from;

    sd = socket(AF_INET, SOCK_STREAM, 0);
    if(sd == -1) return errno;

    int opt = 1;
    setsockopt(sd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    memset(&server, 0, sizeof(server));
    server.sin_family = AF_INET;
    server.sin_addr.s_addr = htonl(INADDR_ANY);
    server.sin_port = htons(PORT);

    if(bind(sd, (struct sockaddr*)&server, sizeof(server)) == -1) return errno;
    if(listen(sd, 5) == -1) return errno;

    printf("[server] Asteptam conexiuni pe portul %d...\n", PORT);

    while(1) {
        socklen_t length = sizeof(from);
        int client = accept(sd, (struct sockaddr*)&from, &length);
        if(client < 0) continue;

        client_count++;
        printf("[server] Client conectat\n");
        int* pclient = malloc(sizeof(int));
        if(!pclient) { close(client); continue; }
        *pclient = client;

        pthread_t tid;
        if(pthread_create(&tid, NULL, handle_client, pclient) != 0) {
            close(client);
            free(pclient);
            continue;
        }
        pthread_detach(tid);
    }

    close(sd);
    return 0;
}
