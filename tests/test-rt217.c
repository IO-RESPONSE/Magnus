#define main magnus_server_main
#include "../src/magnus.c"
#undef main
#include <assert.h>

int main(void)
{
    int capture[2] = {-1, -1};
    int saved = dup(STDERR_FILENO);
    char log[1024] = {0};
    FILE *input = fopen("/dev/null", "rb");
    int fd = open("/dev/null", O_RDONLY);
    assert(saved >= 0 && input != NULL && fd >= 0);
    assert(pipe(capture) == 0);
    assert(dup2(capture[1], STDERR_FILENO) == STDERR_FILENO);
    assert(close(capture[1]) == 0);
    assert(magnus_stderr_mode() == MAGNUS_STDERR_POLL);

    errno = ERANGE;
    magnus_close_fd_preserve_errno(fd, "valid");
    assert(errno == ERANGE);
    magnus_close_fd_preserve_errno(fd, "closed");
    assert(errno == ERANGE);
    /* Invalidate the backing fd immediately before read-only fclose. */
    assert(close(fileno(input)) == 0);
    errno = ERANGE;
    magnus_close_secret_file(input);
    assert(errno == ERANGE);
    magnus_unlink_socket("", "missing");
    assert(errno == ERANGE);
    magnus_unlink_socket(".", "directory");
    assert(errno == ERANGE);

    assert(dup2(saved, STDERR_FILENO) == STDERR_FILENO);
    assert(close(saved) == 0);
    assert(read(capture[0], log, sizeof(log) - 1) > 0);
    assert(close(capture[0]) == 0);
    assert(strstr(log, "valid") == NULL && strstr(log, "missing") == NULL);
    assert(strstr(log, "closed close failed") != NULL);
    assert(strstr(log, "affinity secret fclose failed") != NULL);
    assert(strstr(log, "directory socket unlink failed") != NULL);
    return 0;
}
