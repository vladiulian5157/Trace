#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <ctype.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <SFML/Graphics.hpp>
#include <vector>
#include <string>

static void upper_first_token(char* s) {
    for(size_t i = 0; s[i] && !isspace((unsigned char)s[i]); i++) {
        s[i] = (char)toupper((unsigned char)s[i]);
    }
}

struct Hop {
    int ttl;
    std::string ip;
    double rtt;
    bool timeout;
    bool unstable;
};

void vizualizare_harta(const std::vector<Hop>& hops) {
    sf::RenderWindow window(sf::VideoMode(1200, 800), "Vizualizare Traseu");
    window.setFramerateLimit(60);
    sf::Font font;
    font.loadFromFile("arial.ttf");

    int noduri_per_rand = 12;
    float startX = 100, startY = 150;
    float stepX = 80, stepY = 120;

    while (window.isOpen()) {
        sf::Event event;
        while (window.pollEvent(event)) {
            if (event.type == sf::Event::Closed)
                window.close();
        }

        window.clear(sf::Color(10, 10, 30));

        for (size_t i = 0; i < hops.size(); i++) {
            const Hop& h = hops[i];
            int rand = i / noduri_per_rand;
            int coloana = i % noduri_per_rand;
            float x = startX + coloana * stepX;
            float y = startY + rand * stepY;

            sf::CircleShape node(12);
            if (h.timeout) node.setFillColor(sf::Color::Red);
            else if (h.unstable) node.setFillColor(sf::Color::Cyan);
            else node.setFillColor(sf::Color::Cyan);

            node.setPosition(x, y);
            window.draw(node);

            if (i > 0) {
                int rand_prev = (i - 1) / noduri_per_rand;
                int col_prev = (i - 1) % noduri_per_rand;
                float x_prev = startX + col_prev * stepX;
                float y_prev = startY + rand_prev * stepY;

                sf::Vertex line[] = {
                    sf::Vertex(sf::Vector2f(x_prev + 12, y_prev + 12), sf::Color::White),
                    sf::Vertex(sf::Vector2f(x + 12, y + 12), sf::Color::White)
                };
                window.draw(line, 2, sf::Lines);
            }
        }

        if (!hops.empty()) {
            sf::Text src("Sursa: " + hops.front().ip, font, 16);
            src.setFillColor(sf::Color::White);
            src.setPosition(startX - 20, startY - 40);
            window.draw(src);

            int rand_last = (hops.size()-1) / noduri_per_rand;
            int col_last = (hops.size()-1) % noduri_per_rand;
            float x_last = startX + col_last * stepX;
            float y_last = startY + rand_last * stepY;

            sf::Text dst("Destinatie: " + hops.back().ip, font, 16);
            dst.setFillColor(sf::Color::White);
            dst.setPosition(x_last - 20, y_last - 40);
            window.draw(dst);
        }

        window.display();
    }
}

int main() {
    freopen("/dev/null", "w", stderr);

    int sd;
    struct sockaddr_in server;
    char server_ip[64];
    int port;

    printf("Introdu adresa serverului: ");
    if (scanf("%63s", server_ip) != 1) { fprintf(stderr, "[client] IP invalid.\n"); return 1; }
    printf("Introdu portul serverului: ");
    if (scanf("%d", &port) != 1) { fprintf(stderr, "[client] Port invalid.\n"); return 1; }
    getchar();

    sd = socket(AF_INET, SOCK_STREAM, 0);
    if(sd == -1) { perror("[client] socket()"); return errno; }

    memset(&server, 0, sizeof(server));
    server.sin_family = AF_INET;
    inet_pton(AF_INET, server_ip, &server.sin_addr);
    server.sin_port = htons(port);

    if(connect(sd, (struct sockaddr*)&server, sizeof(server)) == -1) {
        printf("[client] ERROR: unable to connect to %s:%d\n", server_ip, port);
        close(sd);
        return errno;
    }

    printf("Conectat la server %s:%d\n", server_ip, port);
    printf("Scrie comenzi (TRACE, REFRESH, CONFIG, STATUS, FOCUS, FILTER, HELP, STOP, EXIT)\n");

    char msg[256], buf[1024], response[8192];
    while(1) {
        printf(">> ");
        fflush(stdout);

        memset(msg, 0, sizeof(msg));
        if (!fgets(msg, sizeof(msg), stdin)) {
            printf("[client] EOF pe stdin. Iesire...\n");
            break;
        }
        msg[strcspn(msg, "\n")] = 0;
        if(strlen(msg) == 0) continue;

        upper_first_token(msg);

        if(write(sd, msg, strlen(msg)) <= 0) {
            perror("[client] write()");
            break;
        }

        char current_cmd[32] = {0};
        sscanf(msg, "%31s", current_cmd);
        char end_marker[64];
        snprintf(end_marker, sizeof(end_marker), "END %s", current_cmd);

        response[0] = '\0';
        while(1) {
            int n = read(sd, buf, sizeof(buf)-1);
            if(n <= 0) {
                printf("[client] Serverul a inchis conexiunea.\n");
                close(sd);
                return 0;
            }
            buf[n] = '\0';
            printf("%s", buf);
            strncat(response, buf, sizeof(response) - strlen(response) - 1);

            if (strstr(response, end_marker)) break;
            if (strstr(response, "ERROR invalid_command") ||
                strstr(response, "Server closing connection")) break;
        }

        if(strcmp(current_cmd, "TRACE") == 0) {
            if (strstr(response, "ERROR")) continue;

            std::vector<Hop> hops;
            char* line = strtok(response, "\n");
            while (line) {
                int ttl; char ip[64]; double rtt;
                if (sscanf(line, "HOP %d %63s %lfms", &ttl, ip, &rtt) == 3) {
                    hops.push_back({ttl, ip, rtt, false, false});
                } else if (sscanf(line, "TIMEOUT %d", &ttl) == 1) {
                    hops.push_back({ttl, "*", 0.0, true, false});
                } else if (strstr(line, "ALERT hop")) {
                    int alert_ttl;
                    if (sscanf(line, "ALERT hop %d", &alert_ttl) == 1 && alert_ttl <= (int)hops.size()) {
                        hops[alert_ttl - 1].unstable = true;
                    }
                }
                line = strtok(NULL, "\n");
            }

            if (!hops.empty() && fork() == 0) {
                vizualizare_harta(hops);
                exit(0);
            }
        }

        if(strcmp(current_cmd, "STOP") == 0 || strcmp(current_cmd, "EXIT") == 0) {
            break;
        }
    }

    close(sd);
    return 0;
}
