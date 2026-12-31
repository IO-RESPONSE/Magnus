/* White-box unit test for RT-162 checked cleanup helpers in src/magnusd.c.
 *
 * Verifies:
 *   1. magnusd_close_fd() closes valid fds, ignores negative fds, logs a
 *      diagnostic on EBADF, and preserves caller errno across every path.
 *   2. magnusd_close_fd_postfork() closes valid fds, ignores negative fds,
 *      stays silent (async-signal-safe) on EBADF, and preserves caller errno.
 *   3. magnusd_fclose_file() closes valid FILE* streams, ignores NULL, logs
 *      a diagnostic when fclose() fails, and preserves caller errno.
 *   4. magnusd_unlink_path() unlinks regular files, ignores NULL/"" and
 *      ENOENT silently, logs a diagnostic on non-ENOENT failures (EISDIR),
 *      and preserves caller errno across every path.
 */
#define main magnusd_real_main
#include "../src/magnusd.c"
#undef main

#include <assert.h>

static int
capture_stderr_start(int *saved_stderr)
{
    int pipe_fds[2] = {-1, -1};
    assert(pipe(pipe_fds) == 0);
    *saved_stderr = dup(STDERR_FILENO);
    assert(*saved_stderr >= 0);
    assert(dup2(pipe_fds[1], STDERR_FILENO) == STDERR_FILENO);
    assert(close(pipe_fds[1]) == 0);
    /* Force magnus_diag() to re-probe fd 2 as a pipe. */
    assert(magnus_stderr_mode() == MAGNUS_STDERR_POLL);
    return pipe_fds[0];
}

static size_t
capture_stderr_finish(int read_fd, int saved_stderr, char *buf, size_t cap)
{
    ssize_t n = 0;
    assert(buf != NULL && cap > 1);
    assert(dup2(saved_stderr, STDERR_FILENO) == STDERR_FILENO);
    assert(close(saved_stderr) == 0);
    assert(magnus_stderr_mode() != MAGNUS_STDERR_DEAD);
    n = read(read_fd, buf, cap - 1);
    assert(n >= 0);
    buf[(size_t) n] = '\0';
    assert(close(read_fd) == 0);
    return (size_t) n;
}

int
main(void)
{
    int pipe_fds[2] = {-1, -1};
    int saved_stderr = -1;
    int cap_fd = -1;
    char output[1024] = {0};
    char tmp_path[128] = "/tmp/magnusd-rt162-file-XXXXXX";
    char tmp_dir[128] = "/tmp/magnusd-rt162-dir-XXXXXX";
    int tmp_fd = -1;
    FILE *fp = NULL;

    /* 1. magnusd_close_fd: valid fd, negative fd, and EBADF error path. */
    assert(pipe(pipe_fds) == 0);
    errno = EACCES;
    magnusd_close_fd(pipe_fds[0], "rt162 pipe read");
    assert(errno == EACCES);
    assert(fcntl(pipe_fds[0], F_GETFD) == -1 && errno == EBADF);

    errno = ENOSPC;
    magnusd_close_fd(-1, "rt162 negative");
    assert(errno == ENOSPC);

    {
        /* Use a high closed fd number so capture_stderr_start()'s pipe()
         * cannot reuse it. */
        int bad_fd = fcntl(pipe_fds[1], F_DUPFD_CLOEXEC, 200);
        assert(bad_fd >= 200);
        assert(close(bad_fd) == 0);
        cap_fd = capture_stderr_start(&saved_stderr);
        errno = EPERM;
        magnusd_close_fd(bad_fd, "rt162 closed fd");
        assert(errno == EPERM);
        assert(capture_stderr_finish(cap_fd, saved_stderr, output, sizeof(output)) > 0);
        assert(strstr(output, "magnusd: close rt162 closed fd") != NULL);

        /* 2. magnusd_close_fd_postfork: valid fd, negative fd, and silent EBADF. */
        errno = EINVAL;
        magnusd_close_fd_postfork(pipe_fds[1]);
        assert(errno == EINVAL);
        assert(fcntl(pipe_fds[1], F_GETFD) == -1 && errno == EBADF);

        errno = EBUSY;
        magnusd_close_fd_postfork(-1);
        assert(errno == EBUSY);

        cap_fd = capture_stderr_start(&saved_stderr);
        errno = EROFS;
        magnusd_close_fd_postfork(bad_fd);
        assert(errno == EROFS);
        assert(capture_stderr_finish(cap_fd, saved_stderr, output, sizeof(output)) == 0);
    }

    /* 3. magnusd_fclose_file: valid stream, NULL, and failing fclose(). */
    errno = EEXIST;
    magnusd_fclose_file(NULL, "rt162 null");
    assert(errno == EEXIST);

    tmp_fd = mkostemp(tmp_path, O_CLOEXEC);
    assert(tmp_fd >= 0);
    fp = fdopen(tmp_fd, "w");
    assert(fp != NULL);
    errno = EAGAIN;
    magnusd_fclose_file(fp, tmp_path);
    assert(errno == EAGAIN);

    /* Force fclose() failure by closing the underlying fd AFTER setting up
     * stderr capture so the capture pipe cannot reuse fileno(fp). */
    fp = fopen(tmp_path, "r");
    assert(fp != NULL);
    cap_fd = capture_stderr_start(&saved_stderr);
    assert(close(fileno(fp)) == 0);
    errno = EPIPE;
    magnusd_fclose_file(fp, tmp_path);
    assert(errno == EPIPE);
    assert(capture_stderr_finish(cap_fd, saved_stderr, output, sizeof(output)) > 0);
    assert(strstr(output, "magnusd: fclose ") != NULL);

    /* 4. magnusd_unlink_path: existing file, ENOENT silent, NULL/"", EISDIR logged. */
    errno = ECHILD;
    magnusd_unlink_path(tmp_path);
    assert(errno == ECHILD);
    assert(access(tmp_path, F_OK) == -1 && errno == ENOENT);

    cap_fd = capture_stderr_start(&saved_stderr);
    errno = ETIMEDOUT;
    magnusd_unlink_path(NULL);
    assert(errno == ETIMEDOUT);
    magnusd_unlink_path("");
    assert(errno == ETIMEDOUT);
    magnusd_unlink_path(tmp_path);
    assert(errno == ETIMEDOUT);
    assert(capture_stderr_finish(cap_fd, saved_stderr, output, sizeof(output)) == 0);

    assert(mkdtemp(tmp_dir) != NULL);
    cap_fd = capture_stderr_start(&saved_stderr);
    errno = EIO;
    magnusd_unlink_path(tmp_dir);
    assert(errno == EIO);
    assert(capture_stderr_finish(cap_fd, saved_stderr, output, sizeof(output)) > 0);
    assert(strstr(output, "magnusd: unlink ") != NULL);
    assert(rmdir(tmp_dir) == 0);

    return 0;
}
