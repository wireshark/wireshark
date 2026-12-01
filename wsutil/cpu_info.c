/* cpu_info.c
 * Routines to report CPU information
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#define WS_LOG_DOMAIN LOG_DOMAIN_WSUTIL

#include "config.h"
#include <wsutil/cpu_info.h>

#include <errno.h>
#include <string.h>
#include <stdlib.h>

#include <wsutil/ws_cpuid.h>
#include <wsutil/file_util.h>

#if defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__) || defined(__DragonFly__) || defined(__APPLE__)
  #define HAVE_SYSCTL
#elif defined(sun) || defined(__sun)
  #define HAVE_SYSINFO
#endif

#if defined(_WIN32)
  #include <windows.h>
  #include <wsutil/win32-utils.h>
#elif defined(HAVE_SYSCTL)
  #include <sys/types.h>
  #include <sys/sysctl.h>
#elif defined(HAVE_SYSINFO)
  #include <sys/systeminfo.h>
#endif

#ifdef HAVE_CPUINFO
  #include <cpuinfo.h>
  static bool cpuinfo_is_initialized;
#endif

/*
 * Functions used for the GTree we use to keep a list of *unique*
 * model strings.
 */
static int
compare_model_names(const void *a, const void *b, void * user_data _U_)
{
    return strcmp((const char *)a, (const char *)b);
}

struct string_info {
    GString *str;
    const char *sep;
};

static gboolean
add_model_name_to_string(void * key, void * value _U_,
                         void * data)
{
    struct string_info *info = (struct string_info *)data;

    /* Separate this from the previous entry, if necessary. */
    if (info->sep != NULL)
        g_string_append(info->str, info->sep);

    /* Now add the model name. */
    g_string_append(info->str, g_strstrip((char *)key));

    /*
     * There will *definitely* need to be a separator for any subsequent
     * model string.
     */
    info->sep = ", ";

    /* Keep going. */
    return false;
}

static const char *
get_translator_name(void)
{
  #if defined(__APPLE__) /* Darwin */
    /*
     * OK, are we running x86(-64) code on Arm(64) under Rosetta?
     *
     * See
     *
     *    https://developer.apple.com/documentation/apple-silicon/about-the-rosetta-translation-environment#Determine-Whether-Your-App-Is-Running-as-a-Translated-Binary
     */
    int proc_translated;
    size_t proc_translated_len = sizeof proc_translated;

    if (sysctlbyname("sysctl.proc_translated", &proc_translated,
                     &proc_translated_len, NULL, 0) == -1) {
        /*
         * errno = ENOENT means there's no such name; presumably
         * that means there's no translator to check for, so we're
         * not running under translation.
         *
         * For other errors, we just punt.
         */
        return NULL;
    }
    return proc_translated ? "Rosetta 2" : NULL;
  #else
    /*
     * XXX - handle Windows x86-64-to-ARM64 translator, possibly with
     * IsWow64Process2(); see
     *
     *    https://learn.microsoft.com/en-us/windows/win32/api/wow64apiset/nf-wow64apiset-iswow64process2
     *
     * Any others?
     */
    return NULL;
  #endif
}

#ifdef HAVE_CPUINFO
/*
 * Depending on how it was built, cpuinfo logs debugging and informational
 * messages to the standard output, and warnings and errors to the standard
 * error; for example, the vcpkg debug build logs debugging messages. It
 * writes them with write() on UN*X, and with WriteFile() on the handles
 * from GetStdHandle() on Windows, bypassing stdio. That can corrupt what we
 * write to those streams, such as a capture file that dumpcap writes to
 * the standard output, or dumpcap's messages to its parent.
 *
 * So while cpuinfo initializes, which is when it logs, point the standard
 * output and error at temporary files, and afterwards log what it wrote
 * with our own logging. This affects the whole process, so it should be
 * done as briefly as possible. It only happened at startup in our programs;
 * later calls don't reinitialize and just fetch the existing info.
 */

/* Don't log more than this much of a stream. */
#define STD_STREAM_CAPTURE_MAX  (64 * 1024)

struct std_stream_capture {
    enum ws_log_level level;    /* level at which to log what was written */
    bool active;
#ifdef _WIN32
    DWORD std_handle;           /* STD_OUTPUT_HANDLE or STD_ERROR_HANDLE */
    HANDLE saved_handle;
    HANDLE file;                /* deleted when closed */
#else
    int std_fd;                 /* STDOUT_FILENO or STDERR_FILENO */
    int saved_fd;
    int file_fd;                /* already unlinked */
#endif
};

static void
std_stream_capture_start(struct std_stream_capture *capture, FILE *stream,
                         enum ws_log_level level)
{
    capture->level = level;
    capture->active = false;
    /* Write out anything we've buffered to the real stream first. */
    fflush(stream);
#ifdef _WIN32
    WCHAR dir[MAX_PATH + 1];
    WCHAR path[MAX_PATH + 1];

    capture->std_handle = (stream == stdout) ? STD_OUTPUT_HANDLE : STD_ERROR_HANDLE;
    if (GetTempPathW((DWORD)G_N_ELEMENTS(dir), dir) == 0 ||
        GetTempFileNameW(dir, L"wsc", 0, path) == 0) {
        ws_debug("Can't get a temporary file name for cpuinfo output: %s",
                 win32strerror(GetLastError()));
        return;
    }
    capture->file = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                                CREATE_ALWAYS,
                                FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE,
                                NULL);
    if (capture->file == INVALID_HANDLE_VALUE) {
        ws_debug("Can't create a temporary file for cpuinfo output: %s",
                 win32strerror(GetLastError()));
        DeleteFileW(path);
        return;
    }
    capture->saved_handle = GetStdHandle(capture->std_handle);
    if (!SetStdHandle(capture->std_handle, capture->file)) {
        ws_debug("Can't redirect a standard stream for cpuinfo: %s",
                 win32strerror(GetLastError()));
        CloseHandle(capture->file);
        return;
    }
#else
    GError *err = NULL;
    char *path;

    capture->std_fd = fileno(stream);
    capture->file_fd = g_file_open_tmp("wireshark_cpuinfo_XXXXXX", &path, &err);
    if (capture->file_fd == -1) {
        ws_debug("Can't create a temporary file for cpuinfo output: %s",
                 err->message);
        g_error_free(err);
        return;
    }
    ws_unlink(path);
    g_free(path);
    capture->saved_fd = ws_dup(capture->std_fd);
    if (capture->saved_fd == -1) {
        ws_debug("Can't save a standard stream for cpuinfo: %s", g_strerror(errno));
        ws_close(capture->file_fd);
        return;
    }
    if (dup2(capture->file_fd, capture->std_fd) == -1) {
        ws_debug("Can't redirect a standard stream for cpuinfo: %s", g_strerror(errno));
        ws_close(capture->saved_fd);
        ws_close(capture->file_fd);
        return;
    }
#endif
    capture->active = true;
}

static void
std_stream_capture_finish(struct std_stream_capture *capture)
{
    char *buf;
    size_t len = 0;

    if (!capture->active) {
        return;
    }
    buf = g_malloc(STD_STREAM_CAPTURE_MAX + 1);
    /* Restore the stream, and read back what was written to it. */
#ifdef _WIN32
    DWORD bytes_read;

    SetStdHandle(capture->std_handle, capture->saved_handle);
    if (SetFilePointer(capture->file, 0, NULL, FILE_BEGIN) != INVALID_SET_FILE_POINTER) {
        while (len < STD_STREAM_CAPTURE_MAX &&
               ReadFile(capture->file, buf + len, (DWORD)(STD_STREAM_CAPTURE_MAX - len),
                        &bytes_read, NULL) && bytes_read > 0) {
            len += bytes_read;
        }
    }
    CloseHandle(capture->file);
#else
    ws_file_ssize_t bytes_read;

    dup2(capture->saved_fd, capture->std_fd);
    ws_close(capture->saved_fd);
    if (ws_lseek64(capture->file_fd, 0, SEEK_SET) == 0) {
        while (len < STD_STREAM_CAPTURE_MAX &&
               (bytes_read = ws_read(capture->file_fd, buf + len,
                                     STD_STREAM_CAPTURE_MAX - len)) > 0) {
            len += (size_t)bytes_read;
        }
    }
    ws_close(capture->file_fd);
#endif
    capture->active = false;

    /* Log each line, without the line ending. */
    buf[len] = '\0';
    char **lines = g_strsplit(buf, "\n", -1);
    for (char **line = lines; *line != NULL; line++) {
        g_strchomp(*line);
        if (**line != '\0') {
            ws_log(WS_LOG_DOMAIN, capture->level, "%s", *line);
        }
    }
    g_strfreev(lines);
    g_free(buf);
}

static bool
try_cpuinfo(GTree* model_names)
{
    static bool tried_cpuinfo_init = false;
    if (!tried_cpuinfo_init) {
        struct std_stream_capture out_capture, err_capture;

        /* XXX - If we really cared, we could string match against the
         * common prefixes cpuinfo used, remove them and send to the
         * exact same log level. Probably overkill. Also note we'll
         * log all the debug messages before all the warnings at the
         * end, instead of preserving the exact order. */
        std_stream_capture_start(&out_capture, stdout, LOG_LEVEL_DEBUG);
        std_stream_capture_start(&err_capture, stderr, LOG_LEVEL_WARNING);
        cpuinfo_is_initialized = cpuinfo_initialize();
        std_stream_capture_finish(&err_capture);
        std_stream_capture_finish(&out_capture);
        if (cpuinfo_is_initialized) {
            atexit(cpuinfo_deinitialize);
        }
        tried_cpuinfo_init = true;
    }
    if (cpuinfo_is_initialized) {
        char* model_name;
        for (uint32_t i = 0; i < cpuinfo_get_packages_count(); i++) {
            model_name = g_strdup(cpuinfo_get_package(i)->name);

            /*
             * Add an entry to the tree with the model name as key and
             * a null value.  There will only be one such entry in the
             * tree; if there's already such an entry, it will be left
             * alone, and model_name will be freed, otherwise a new
             * node will be created using model_name as the key.
             *
             * Thus, we don't free model_name; either it will be freed
             * for us, or it will be used in the tree and freed when we
             * free the tree.
             */
            g_tree_insert(model_names, model_name, NULL);
        }
        return true;
    }
    return false;
}
#else
static bool
try_cpuinfo(GTree* model_names _U_)
{
    return false;
}
#endif

static bool
try_platform_cpuinfo(GTree *model_names) {
#if defined(__linux__)
    /*
     * We scan /proc/cpuinfo looking for lines that begins with
     * "model name\t: ", and extract what comes after that prefix.
     *
     * /proc/cpuinfo can report information about multiple "CPU"s.
     * A "CPU" appears to be a CPU core, so this treats a multi-core
     * chip as multiple CPUs (which is arguably should), but doesn't
     * appear to treat a multi-threaded core as multiple CPUs.
     *
     * So we accumulate a table of *multiple* CPU strings, saving
     * one copy of each unique string, and glue them together at
     * the end.  We use a GTree for this.
     *
     * We test for Linux first, so that, even if you're on a Linux
     * that supports sysctl(), we don't use it, we scan /proc/cpuinfo,
     * as that's the right way to do this.
     */
    FILE *proc_cpuinfo;

    proc_cpuinfo = ws_fopen("/proc/cpuinfo", "r");
    if (proc_cpuinfo == NULL) {
        /* Just give up. */
        return false;
    }

    char *line = NULL;
    size_t linecap = 0;
    static const char prefix[] = "model name\t: ";
    #define PREFIX_STRLEN (sizeof prefix - 1)
    ssize_t linelen;

    /*
     * Read lines from /proc/cpuinfo; stop when we either hit an EOF
     * or get an error.
     */
    for (;;) {
        linelen = getline(&line, &linecap, proc_cpuinfo);
        if (linelen == -1) {
           /* EOF or error; just stop. */
           break;
        }
        /* Remove trailing newline. */
        if (linelen != 0)
            line[linelen - 1] = '\0';
        if (strncmp(line, prefix, PREFIX_STRLEN) == 0) {
            /* OK, we have a model name. */
            char *model_name;

            /* Get everything after the prefix. */
            model_name = g_strdup(line + PREFIX_STRLEN);

            /*
             * Add an entry to the tree with the model name as key and
             * a null value.  There will only be one such entry in the
             * tree; if there's already such an entry, it will be left
             * alone, and model_name will be freed, otherwise a new
             * node will be created using model_name as the key.
             *
             * Thus, we don't free model_name; either it will be freed
             * for us, or it will be used in the tree and freed when we
             * free the tree.
             */
            g_tree_insert(model_names, model_name, NULL);
        }
    }

    fclose(proc_cpuinfo);
#define xx_free free  /* hack so check_apis.py doesn't complain */
    xx_free(line);    /* yes, free(), as getline() mallocates it */
#elif defined(_WIN32)
    /*
     * They're in the Registry.  (Isn't everything?)
     */
    HKEY processors_key;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor",
                      0, KEY_READ, &processors_key) != ERROR_SUCCESS) {
        /* Just give up. */
        return false;
    }

    /*
     * The processors appear under that key.  Enumerate all the keys
     * under it.
     */
    DWORD num_subkeys;
    DWORD max_subkey_len;
    wchar_t *subkey_buf;

    /*
     * How many subkeys are there, and what's the biggest subkey size?
     *
     * I assume that when the documentation says that some number is
     * in units of "Unicode characters" they mean "units of elements
     * of UTF-16 characters", i.e. "units of 2-octet items".
     */
    if (RegQueryInfoKeyW(processors_key, NULL, NULL, NULL, &num_subkeys,
                         &max_subkey_len, NULL, NULL, NULL, NULL, NULL,
                         NULL) != ERROR_SUCCESS) {
        /* Just give up. */
        return false;
    }

    /*
     * max_subkey_len does not count the trailing '\0'.  Add it.
     */
    max_subkey_len++;

    /*
     * Allocate a buffer for the subkey.
     */
    subkey_buf = g_new(wchar_t, max_subkey_len);
    if (subkey_buf == NULL) {
        /* Just give up. */
        return false;
    }

    for (DWORD processor_index = 0; processor_index < num_subkeys;
         processor_index++) {
        /*
         * The documentation says that this is "in characters"; I'm
         * assuming, for now, that they mean "Unicode characters",
         * meaning "2-octet items".
         */
        DWORD subkey_bufsize = max_subkey_len;
        if (RegEnumKeyExW(processors_key, processor_index, subkey_buf,
                          &subkey_bufsize, NULL, NULL, NULL,
                          NULL) != ERROR_SUCCESS) {
            /* Just exit the loop. */
            break;
        }

        /*
         * Get the length of processor name string for this processor.
         *
         * That's the "ProcessorNameString" value for the subkey of
         * processors_key with the name in subkey_buf.
         *
         * It's a string, so only allow REG_SZ values.
         */
        DWORD model_name_bufsize;

        model_name_bufsize = 0;
        if (RegGetValueW(processors_key, subkey_buf, L"ProcessorNameString",
                         RRF_RT_REG_SZ, NULL, NULL,
                         &model_name_bufsize) != ERROR_SUCCESS) {
            /* Just exit the loop. */
            break;
        }

        /*
         * Allocate a buffer for the string, as UTF-16.
         * The retrieved length includes the terminating '\0'.
         */
        wchar_t *model_name_wchar = g_malloc(model_name_bufsize);
        if (RegGetValueW(processors_key, subkey_buf, L"ProcessorNameString",
                         RRF_RT_REG_SZ, NULL, model_name_wchar,
                         &model_name_bufsize) != ERROR_SUCCESS) {
            /* Just exit the loop. */
            g_free(model_name_wchar);
            break;
        }

        /* Convert it to UTF-8. */
        char *model_name = g_utf16_to_utf8(model_name_wchar, -1, NULL, NULL, NULL);
        g_free(model_name_wchar);

        /*
         * Add an entry to the tree with the model name as key and
         * a null value.  There will only be one such entry in the
         * tree; if there's already such an entry, it will be left
         * alone, and model_name will be freed, otherwise a new
         * node will be created using model_name as the key.
         *
         * Thus, we don't free model_name; either it will be freed
         * for us, or it will be used in the tree and freed when we
         * free the tree.
         */
        g_tree_insert(model_names, model_name, NULL);
    }

    g_free(subkey_buf);

    /*
     * Close the registry key.
     */
    RegCloseKey(processors_key);
#elif defined(HAVE_SYSCTL)
    /*
     * Fetch the string using the appropriate sysctl.
     */
    size_t model_name_len;
    char *model_name;
  #if defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__DragonFly__)
    /*
     * Thanks, OpenBSD guys, for not having APIs to map MIB names to
     * MIB values!  Just construct the MIB entry directly.
     *
     * We also do that for FreeBSD and DragonFly BSD, because we can.
     *
     * FreeBSD appears to support this for x86, PowerPC/Power ISA, and
     * Arm.  OpenBSD appears to support this for a number of
     * architectures.  DragonFly BSD appears to support it only for
     * x86, but I think they only run on x86-64 now, and may never
     * have run on anything non-x86.
     */
    int mib[2] = { CTL_HW, HW_MODEL };
    size_t miblen = 2;
  #else
    /* These require a lookup, as they don't have #defines. */
    #if defined(__APPLE__) /* Darwin */
        /*
         * The code seems to support this on both x86 and ARM.
         */
        #define BRAND_STRING_SYSCTL "machdep.cpu.brand_string"
        #define MIB_DEPTH 3
    #elif defined(__NetBSD__)
        /*
         * XXX - the "highly portable Unix-like Open Source operating
         * system" that "is available for a wide range of platforms"
         * doesn't seem to support this except on x86, and doesn't
         * seem to support any other MIB for, for example, ARM64.
         *
         * Maybe someday, so use it anyway.
         */
        #define BRAND_STRING_SYSCTL "machdep.cpu_brand"
        #define MIB_DEPTH 2
    #endif
    int mib[MIB_DEPTH];
    size_t miblen = MIB_DEPTH;

    /* Look up the sysctl name and get the MIB. */
    if (sysctlnametomib(BRAND_STRING_SYSCTL, mib, &miblen) == -1) {
        /*
         * Either there's no such string or something else went wrong.
         * Just give up.
         */
        return false;
    }
  #endif
    if (sysctl(mib, (u_int)miblen, NULL, &model_name_len, NULL, 0) == -1) {
        /*
         * Either there's no such string or something else went wrong.
         * Just give up.
         */
        return false;
    }
    model_name = g_malloc(model_name_len);
    if (sysctl(mib, (u_int)miblen, model_name, &model_name_len, NULL, 0) == -1) {
        /*
         * Either there's no such string or something else went wrong.
         * Just give up.
         */
        g_free(model_name);
        return false;
    }
    g_tree_insert(model_names, model_name, NULL);
#elif defined(HAVE_SYSINFO) && defined(SI_CPUBRAND)
    /*
     * Solaris.  Use sysinfo() with SI_CPUBRAND; the documentation
     * indicates that it works on SPARC as well as x86.
     *
     * Unfortunately, SI_CPUBRAND seems to be a recent addition, so
     * older versions of Solaris - dating back to some versions of
     * 11.3 - don't have it.
     */
    int model_name_len;
    char *model_name;

    /* How big is the model name? */
    model_name_len = sysinfo(SI_CPUBRAND, NULL, 0);
    if (model_name_len == -1) {
        return false;
    }
    model_name = g_malloc(model_name_len);
    if (sysinfo(SI_CPUBRAND, model_name, model_name_len) == -1) {
        return false;
    }
    g_tree_insert(model_names, model_name, NULL);
#else
    /*
     * OS for which we don't support the "get the CPU type" call; we
     * use ws_cpuid(), which uses CPUID on x86 and doesn't get any
     * information for other instruction sets.
     */
    uint32_t CPUInfo[4];
    char CPUBrandString[0x40];
    char *model_name;
    unsigned nExIds;

    /*
     * Calling ws_cpuid with 0x80000000 as the selector argument, i.e.
     * executing a cpuid instruction with EAX equal to 0x80000000 and
     * ECX equal to 0, gets the number of valid extended IDs.
     */
    if (!ws_cpuid(CPUInfo, 0x80000000)) {
        return false;
    }

    nExIds = CPUInfo[0];

    if (nExIds<0x80000005) {
        return false;
    }

    memset(CPUBrandString, 0, sizeof(CPUBrandString));

    /* Interpret CPU brand string */
    ws_cpuid(CPUInfo, 0x80000002);
    memcpy(CPUBrandString, CPUInfo, sizeof(CPUInfo));
    ws_cpuid(CPUInfo, 0x80000003);
    memcpy(CPUBrandString + 16, CPUInfo, sizeof(CPUInfo));
    ws_cpuid(CPUInfo, 0x80000004);
    memcpy(CPUBrandString + 32, CPUInfo, sizeof(CPUInfo));

    model_name = g_strdup(g_strstrip(CPUBrandString));
    g_tree_insert(model_names, model_name, NULL);
#endif

    return true;
}

/*
 * Get the CPU info, and append it to the GString
 *
 * On at least some OSes, there's a call that will return this information
 * for all CPU types for which the OS determines that information, not just
 * x86 processors with CPUID and the brand string.  On those OSes, we use
 * that.
 *
 * On other OSes, we use ws_cpuid(), which will fail unconditionally on
 * non-x86 CPUs.
 */
void
get_cpu_info(GString *str)
{
    GTree *model_names = g_tree_new_full(compare_model_names, NULL, g_free, NULL);
    const char *translator_name;

    if (!try_cpuinfo(model_names) && !try_platform_cpuinfo(model_names)) {
        g_tree_destroy(model_names);
        return;
    }

    int num_model_names = g_tree_nnodes(model_names);

    if (num_model_names > 0) {
        /*
         * We have at least one model name, so add the name(s) to
         * the string.
         */
        if (num_model_names > 1) {
            /*
             * There's more than one, so put the list inside curly
             * brackets.
             */
            g_string_append(str, "{ ");
        }

        /* Iterate over the tree, adding model names to the string. */
        struct string_info info;
        info.str = str;
        info.sep = NULL;
        g_tree_foreach(model_names, add_model_name_to_string, &info);

        if (num_model_names > 1) {
            /*
             * There's more than one, so put the list inside curly
             * brackets.
             */
            g_string_append(str, " }");
        }
    }

    /* We're done; get rid of the tree. */
    g_tree_destroy(model_names);

    /*
     * Are we running under a translator?
     */
    translator_name = get_translator_name();
    if (translator_name != NULL) {
        /*
         * Yes.
         */
         g_string_append(str, " running ");
         g_string_append(str, translator_name);
    }

    /*
     * We do this on all OSes and instruction sets, so that we don't
     * have to figure out how to dredge the "do we have SSE 4.2?"
     * information from whatever source provides it in the OS on
     * x86 processors.  We already have ws_cpuid_sse42() (which we
     * use to determine whether to use SSE 4.2 code to scan buffers
     * for strings), so use that; it always returns "false" on non-x86
     * processors.
     *
     * If you have multiple CPUs, some of which support it and some
     * of which don't, I'm not sure we can guarantee that buffer
     * scanning will work if, for example, the scanning code gets
     * preempted while running on an SSE-4.2-capable CPU  and, when
     * it gets rescheduled, gets rescheduled on a non-SSE-4.2-capable
     * CPU and tries to continue the SSE 4.2-based scan.  So we don't
     * worry about that case; constructing a CPU string is the *least*
     * of our worries in that case.
     */
#ifdef HAVE_CPUINFO
    if (cpuinfo_is_initialized) {
        if (cpuinfo_has_x86_sse4_2()) {
            g_string_append(str, " (with SSE4.2)");
        }
    } else
#endif
    if (ws_cpuid_sse42())
        g_string_append(str, " (with SSE4.2)");
}

/*
 * Editor modelines  -  https://www.wireshark.org/tools/modelines.html
 *
 * Local variables:
 * c-basic-offset: 4
 * tab-width: 8
 * indent-tabs-mode: nil
 * End:
 *
 * vi: set shiftwidth=4 tabstop=8 expandtab:
 * :indentSize=4:tabSize=8:noTabs=true:
 */
