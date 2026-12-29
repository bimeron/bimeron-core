#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static int unix_stream(const char *path, struct sockaddr_un *address) {
    if (strlcpy(address->sun_path, path, sizeof(address->sun_path)) >=
        sizeof(address->sun_path))
        return -1;
    address->sun_family = AF_UNIX;
    address->sun_len = SUN_LEN(address);
    return socket(AF_UNIX, SOCK_STREAM, 0);
}

#ifdef FIXTURE_HELPER
#include <errno.h>
#include <fcntl.h>

int main(int argc, char **argv) {
    if (argc != 3)
        return 1;
    int file = open(argv[2], O_RDONLY);
    if (file >= 0 || (errno != EACCES && errno != EPERM))
        return 2;

    struct sockaddr_un address = {0};
    int fd = unix_stream(argv[1], &address);
    unsigned char configuration, reply;
    unsigned char request = FIXTURE_HELPER;
    if (fd < 0 ||
        connect(fd, (struct sockaddr *)&address, address.sun_len) != 0 ||
        read(fd, &configuration, 1) != 1 || configuration != 'C' ||
        write(fd, &request, 1) != 1 ||
        read(fd, &reply, 1) != 1 || reply != 'B')
        return 3;
    return 0;
}
#else
#include <Security/Security.h>
#include <bsm/libbsm.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <sys/wait.h>

static int verify_peer(int fd, pid_t child, SecRequirementRef requirement) {
    audit_token_t token;
    socklen_t length = sizeof(token);
    if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &length) != 0 ||
        length != sizeof(token) || audit_token_to_pid(token) != child)
        return 0;

    CFDataRef audit = CFDataCreate(NULL, (const UInt8 *)&token, sizeof(token));
    if (audit == NULL)
        return 0;
    const void *keys[] = {kSecGuestAttributeAudit};
    const void *values[] = {audit};
    CFDictionaryRef attributes = CFDictionaryCreate(
        NULL, keys, values, 1, &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks);
    CFRelease(audit);
    if (attributes == NULL)
        return 0;

    SecCodeRef code = NULL;
    OSStatus status = SecCodeCopyGuestWithAttributes(
        NULL, attributes, kSecCSDefaultFlags, &code);
    CFRelease(attributes);
    if (status == errSecSuccess && code != NULL)
        status = SecCodeCheckValidity(code, kSecCSDefaultFlags, requirement);
    int verified = code != NULL && status == errSecSuccess;
    if (code != NULL)
        CFRelease(code);
    if (!verified)
        fprintf(stderr, "Dynamic identity rejected (OSStatus %d)\n", (int)status);
    return verified;
}

static int readable(int fd) {
    struct pollfd event = {.fd = fd, .events = POLLIN};
    return poll(&event, 1, 2000) == 1 && (event.revents & POLLIN);
}

int main(int argc, char **argv) {
    // Arguments are the trusted test requirement, profile and fixture paths.
    if (argc != 7 || argv[1][0] == '\0' || strncmp(argv[4], "FILE=", 5) != 0)
        return 1;
    CFStringRef expression = CFStringCreateWithCString(
        NULL, argv[1], kCFStringEncodingUTF8);
    if (expression == NULL)
        return 1;
    SecRequirementRef requirement = NULL;
    OSStatus status = SecRequirementCreateWithString(
        expression, kSecCSDefaultFlags, &requirement);
    CFRelease(expression);
    if (status != errSecSuccess || requirement == NULL)
        return 1;

    int result = 1, peer = -1;
    pid_t child = -1;
    struct sockaddr_un address = {0};
    int listener = unix_stream(argv[5], &address);
    // The runner owns a private directory and removes its socket afterward.
    if (listener < 0 || fcntl(listener, F_SETFL, O_NONBLOCK) < 0 ||
        bind(listener, (struct sockaddr *)&address, address.sun_len) != 0 ||
        listen(listener, 1) != 0)
        goto cleanup;

    posix_spawnattr_t attributes;
    if (posix_spawnattr_init(&attributes) != 0)
        goto cleanup;
    char *args[] = {"/usr/bin/sandbox-exec", "-f", argv[2], "-D", argv[3],
                    "-D", argv[4], argv[6], argv[5], argv[4] + 5, NULL};
    char *environment[] = {NULL};
    int error = posix_spawnattr_setflags(&attributes, POSIX_SPAWN_CLOEXEC_DEFAULT);
    if (error == 0)
        error = posix_spawn(&child, args[0], NULL, &attributes, args, environment);
    posix_spawnattr_destroy(&attributes);
    if (error != 0) {
        child = -1;
        goto cleanup;
    }

    if (!readable(listener) || (peer = accept(listener, NULL, NULL)) < 0 ||
        !verify_peer(peer, child, requirement)) {
        fputs("Launch rejected before bootstrap\n", stderr);
        goto cleanup;
    }
    int enabled = 1;
    if (setsockopt(peer, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled)) != 0 ||
        fcntl(peer, F_SETFL, O_NONBLOCK) < 0)
        goto cleanup;
    puts("Dynamic identity accepted");
    unsigned char request;
    if (send(peer, "C", 1, 0) != 1 ||
        !readable(peer) || recv(peer, &request, 1, 0) != 1 || request != 'R' ||
        send(peer, "B", 1, 0) != 1 || !readable(peer) ||
        recv(peer, &request, 1, 0) != 0)
        goto cleanup;
    result = 0;

cleanup:
    if (peer >= 0)
        close(peer);
    if (listener >= 0)
        close(listener);
    if (child > 0) {
        int exit_status;
        pid_t reaped = 0;
        // A helper that has closed the socket still has to exit.
        for (int i = 0; result == 0 && reaped == 0 && i < 100; ++i) {
            reaped = waitpid(child, &exit_status, WNOHANG);
            if (reaped < 0 && errno == EINTR)
                reaped = 0;
            if (reaped == 0)
                usleep(10000);
        }
        if (reaped == 0) {
            result = 1;
            kill(child, SIGKILL);
            do {
                reaped = waitpid(child, &exit_status, 0);
            } while (reaped < 0 && errno == EINTR);
        }
        if (reaped != child || !WIFEXITED(exit_status) || WEXITSTATUS(exit_status) != 0)
            result = 1;
    }
    CFRelease(requirement);
    if (result == 0)
        puts("Synthetic bootstrap and broker exchange passed");
    return result;
}
#endif
