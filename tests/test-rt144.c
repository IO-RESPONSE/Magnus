#define main magnus_server_main
#include "../src/magnus.c"
#undef main
#include <assert.h>

/* Use a real server session without listening sockets. Retry only if
 * the clock crosses a fixed-window boundary during the fixture. */
static void check_limit(uint8_t type, unsigned limit)
{
    static magnus_connection_t c;
    nghttp2_frame_hd hd = {0};
    const uint8_t *data = NULL;
    nghttp2_ssize n = 0;
    int calm = 0;
    for (;;) {
        memset(&c, 0, sizeof(c));
        assert(magnus_h2_session_create(&c) == 0);
        magnus_steady_t now = magnus_steady_seconds();
        for (unsigned i = 0; i <= limit; i++) {
            hd.type = type;
            if (type != NGHTTP2_RST_STREAM && i < 3)
                hd.type = i == 2 ? NGHTTP2_PING : NGHTTP2_SETTINGS;
            hd.flags = i == 1 && type != NGHTTP2_RST_STREAM ? NGHTTP2_FLAG_ACK : 0;
            assert(!c.h2_read_eof);
            assert(magnus_h2_on_begin_frame(c.h2_session, &hd, &c) == 0);
        }
        if (now == magnus_steady_seconds()) break;
        nghttp2_session_del(c.h2_session);
    }
    assert(c.h2_read_eof);
    while ((n = nghttp2_session_mem_send2(c.h2_session, &data)) > 0) {
        assert(data != NULL);
        if (data == NULL) break;
        if (n >= 17 && data[3] == NGHTTP2_GOAWAY) {
            assert(memcmp(data + 13, "\0\0\0\013", 4) == 0);
            calm++;
        }
    }
    assert(n == 0 && calm == 1);
    assert(!nghttp2_session_want_read(c.h2_session));
    assert(!nghttp2_session_want_write(c.h2_session));
    magnus_h2_abuse_window_refresh(&c, c.h2_abuse_window_start + 1);
    assert(!c.h2_controls_this_second && !c.h2_resets_received_this_second);
    nghttp2_session_del(c.h2_session);
}

/* Verify callback registration with a single ordinary client preface. */
static void check_preface(unsigned prior)
{
    static magnus_connection_t c;
    static const uint8_t input[] = MAGNUS_H2C_PREFACE
        "\0\0\0\004\0\0\0\0\0";
    const uint8_t *data = NULL;
    nghttp2_ssize n = 0;
    int ack = 0, calm = 0;
    for (;;) {
        memset(&c, 0, sizeof(c));
        assert(magnus_h2_session_create(&c) == 0);
        magnus_steady_t now = magnus_steady_seconds();
        c.h2_abuse_window_start = now;
        c.h2_controls_this_second = prior;
        assert(magnus_h2_mem_recv(&c, input, sizeof(input) - 1) == 0);
        if (now == magnus_steady_seconds()) break;
        nghttp2_session_del(c.h2_session);
    }
    while ((n = nghttp2_session_mem_send2(c.h2_session, &data)) > 0) {
        assert(data != NULL);
        if (data == NULL) break;
        if (n >= 9 && data[3] == NGHTTP2_SETTINGS && data[4] == NGHTTP2_FLAG_ACK)
            ack++;
        if (n >= 17 && data[3] == NGHTTP2_GOAWAY && data[16] == NGHTTP2_ENHANCE_YOUR_CALM)
            calm++;
    }
    assert(n == 0);
    if (prior == 0) assert(ack == 1 && !calm && !c.h2_read_eof);
    else assert(calm == 1 && c.h2_read_eof);
    nghttp2_session_del(c.h2_session);
}

int main(void)
{
    check_preface(0);
    check_preface(32);
    check_limit(NGHTTP2_SETTINGS, 32);
    check_limit(NGHTTP2_PING, 32);
    check_limit(NGHTTP2_RST_STREAM, 50);
    return 0;
}
