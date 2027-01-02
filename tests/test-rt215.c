/* QUIC white-box test. Build with -ffunction-sections -fdata-sections
 * and -Wl,--gc-sections so only the tested helpers need linking. */
#include "../src/magnus_quic.c"
#include <assert.h>

static unsigned diagnostics = 0;
static int observed_errno = 0;

void magnus_diag(const char *format, ...)
{
    assert(format != NULL);
    diagnostics++;
    observed_errno = errno;
    errno = EIO;
}

int main(void)
{
    int fd = dup(STDERR_FILENO);
    assert(fd >= 0);
    errno = EACCES;
    magnus_quic_close_fd_preserve_errno(-1, NULL);
    assert(errno == EACCES && diagnostics == 0);
    magnus_quic_close_fd_preserve_errno(fd, "test");
    assert(errno == EACCES && diagnostics == 0);
    magnus_quic_close_fd_preserve_errno(fd, "test");
    assert(errno == EACCES && diagnostics == 1 && observed_errno == EBADF);
    magnus_quic_check_result(0, "success");
    magnus_quic_check_result(1, "phase response");
    assert(diagnostics == 1);
    magnus_quic_check_result(-1, "submit");
    assert(errno == EACCES && diagnostics == 2);
    return 0;
}
