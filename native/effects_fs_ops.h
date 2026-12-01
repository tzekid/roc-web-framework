#ifndef RF_EFFECTS_FS_OPS_H
#define RF_EFFECTS_FS_OPS_H

/* All leaf operations reuse the capability-root traversal used by fs.read and
 * fs.write. Source and destination are relative to the same application root.
 */
#ifdef _WIN32
typedef struct {
  rf_win_rooted_path parsed;
  wchar_t *leaf;
} rf_leaf;
static void leaf_close(rf_leaf *f) {
  free(f->leaf);
  rf_win_rooted_path_free(&f->parsed);
}
static bool leaf_open(const rf_json *req, const char *field, rf_leaf *out,
                      char **err) {
  wchar_t *root = NULL, *path = NULL;
  bool ok = rf_os_extract_win(req, "root", true, &root, NULL, err) &&
            rf_os_extract_win(req, field, true, &path, NULL, err) &&
            rf_win_parse_rooted_path_w(root, path, false, &out->parsed, err);
  free(root);
  free(path);
  if (!ok)
    return false;
  wchar_t *parent = rf_win_walk_parent(&out->parsed, false, err);
  if (parent) {
    out->leaf = rf_win_join_wide_w(parent, out->parsed.wleaf);
    free(parent);
  }
  return out->leaf != NULL;
}
#else
typedef struct {
  rf_rooted_path parsed;
  int fd;
} rf_leaf;
static void leaf_close(rf_leaf *f) {
  if (f->fd >= 0)
    close(f->fd);
  rf_rooted_path_free(&f->parsed);
}
static bool leaf_open(const rf_json *req, const char *field, rf_leaf *out,
                      char **err) {
  char *root = NULL, *path = NULL;
  out->fd = -1;
  bool ok = rf_os_extract_posix(req, "root", true, &root, NULL, err) &&
            rf_os_extract_posix(req, field, true, &path, NULL, err) &&
            rf_parse_rooted_path(root, path, false, &out->parsed, err);
  free(root);
  free(path);
  if (!ok)
    return false;
  out->fd = rf_open_rooted_parent(&out->parsed, false, err);
  return out->fd >= 0;
}
#endif
/* Delete children relative to the open directory. Directory links are leaves.
 */
#ifdef _WIN32
static char *remove_tree(const wchar_t *path, unsigned depth,
                         uint64_t *budget) {
  if (!*budget || depth > 64)
    return rf_err_fmt("limit_exceeded", "directory removal bound reached");
  --*budget;
  DWORD a = GetFileAttributesW(path);
  if (a == INVALID_FILE_ATTRIBUTES)
    return rf_err_win32("stat", GetLastError());
  if (!(a & FILE_ATTRIBUTE_DIRECTORY))
    return DeleteFileW(path) ? NULL : rf_err_win32("unlink", GetLastError());
  if (!(a & FILE_ATTRIBUTE_REPARSE_POINT)) {
    HANDLE pin = CreateFileW(
        path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (pin == INVALID_HANDLE_VALUE)
      return rf_err_win32("open directory", GetLastError());
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(pin, &info) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
      CloseHandle(pin);
      return rf_err_fmt("path_escape", "directory changed during removal");
    }
    wchar_t *pattern = rf_win_join_wide_w(path, L"*");
    WIN32_FIND_DATAW de;
    HANDLE scan = pattern ? FindFirstFileW(pattern, &de) : INVALID_HANDLE_VALUE;
    DWORD scan_error = GetLastError();
    free(pattern);
    char *error = NULL;
    if (scan != INVALID_HANDLE_VALUE) {
      do {
        if (!wcscmp(de.cFileName, L".") || !wcscmp(de.cFileName, L".."))
          continue;
        wchar_t *child = rf_win_join_wide_w(path, de.cFileName);
        error = child ? remove_tree(child, depth + 1, budget)
                      : rf_err_fmt("io_error", "out of memory");
        free(child);
        if (error)
          break;
      } while (FindNextFileW(scan, &de));
      if (!error && GetLastError() != ERROR_NO_MORE_FILES)
        error = rf_err_win32("list directory", GetLastError());
      FindClose(scan);
    } else if (scan_error != ERROR_FILE_NOT_FOUND)
      error = rf_err_win32("list directory", scan_error);
    CloseHandle(pin);
    if (error)
      return error;
  }
  return RemoveDirectoryW(path)
             ? NULL
             : rf_err_win32("remove directory", GetLastError());
}
#else
static char *remove_tree_at(int parent, const char *name, unsigned depth,
                            uint64_t *budget) {
  if (!*budget || depth > 64)
    return rf_err_fmt("limit_exceeded", "directory removal bound reached");
  --*budget;
  struct stat st;
  if (fstatat(parent, name, &st, AT_SYMLINK_NOFOLLOW) != 0)
    return rf_err_errno("stat", errno);
  if (!S_ISDIR(st.st_mode))
    return unlinkat(parent, name, 0) == 0 ? NULL
                                          : rf_err_errno("unlink", errno);
  int fd =
      openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0)
    return rf_err_errno("open directory", errno);
  DIR *dir = fdopendir(fd);
  if (!dir) {
    int e = errno;
    close(fd);
    return rf_err_errno("open directory", e);
  }
  char *err = NULL;
  for (;;) {
    errno = 0;
    struct dirent *entry = readdir(dir);
    if (!entry) {
      if (errno)
        err = rf_err_errno("read directory", errno);
      break;
    }
    if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, ".."))
      continue;
    err = remove_tree_at(fd, entry->d_name, depth + 1, budget);
    if (err)
      break;
  }
  closedir(dir);
  if (err)
    return err;
  return unlinkat(parent, name, AT_REMOVEDIR) == 0
             ? NULL
             : rf_err_errno("remove directory", errno);
}
#endif
static char *rf_op_delete_tree(const rf_json *req) {
  char *err = NULL;
  uint64_t budget = 10000;
  if (!rf_opt_u64(req, "max_entries", 10000, 1, 100000, &budget, &err))
    return err;
  rf_leaf src = {0};
  if (!leaf_open(req, "path", &src, &err)) {
    leaf_close(&src);
    return err;
  }
#ifdef _WIN32
  err = remove_tree(src.leaf, 0, &budget);
#else
  err = remove_tree_at(src.fd, src.parsed.leaf, 0, &budget);
#endif
  leaf_close(&src);
  return err ? err : rf_strdup("{\"ok\":{}}");
}

static char *rf_op_fs_change(const char *op, const rf_json *req) {
  bool mkdir_op = !strcmp(op, "fs.mkdir"), rename_op = !strcmp(op, "fs.rename");
  rf_leaf src = {0}, dst = {0};
  char *err = NULL;
  if (!leaf_open(req, "path", &src, &err)) {
    leaf_close(&src);
    return err;
  }
  if (!mkdir_op && !leaf_open(req, "to", &dst, &err)) {
    leaf_close(&src);
    leaf_close(&dst);
    return err;
  }
#ifdef _WIN32
  BOOL done = FALSE;
  if (mkdir_op)
    done = CreateDirectoryW(src.leaf, NULL);
  else {
    DWORD attr = GetFileAttributesW(src.leaf);
    if (attr != INVALID_FILE_ATTRIBUTES &&
        (attr & FILE_ATTRIBUTE_REPARSE_POINT))
      err = rf_err_fmt("path_escape", "source is a reparse point");
    else if (attr != INVALID_FILE_ATTRIBUTES) {
      if (rename_op)
        done = MoveFileExW(src.leaf, dst.leaf, MOVEFILE_REPLACE_EXISTING);
      else
        done = CreateHardLinkW(dst.leaf, src.leaf, NULL);
    }
  }
  if (!done && !err)
    err = rf_err_win32(op, GetLastError());
#else
  int done = -1;
  if (mkdir_op)
    done = mkdirat(src.fd, src.parsed.leaf, 0700);
  else {
    struct stat st;
    if (fstatat(src.fd, src.parsed.leaf, &st, AT_SYMLINK_NOFOLLOW) == 0) {
      if (S_ISLNK(st.st_mode))
        err = rf_err_fmt("path_escape", "source is a symbolic link");
      else if (rename_op)
        done = renameat(src.fd, src.parsed.leaf, dst.fd, dst.parsed.leaf);
      else
        done = linkat(src.fd, src.parsed.leaf, dst.fd, dst.parsed.leaf, 0);
    }
  }
  if (done < 0 && !err)
    err = rf_err_errno(op, errno);
#endif
  leaf_close(&src);
  if (!mkdir_op)
    leaf_close(&dst);
  return err ? err : rf_strdup("{\"ok\":{}}");
}

static char *rf_op_host_info(void) {
  uv_utsname_t info;
  if (uv_os_uname(&info) != 0)
    return rf_err_fmt("io_error", "cannot identify host");
  size_t n = 65536;
  char *path = malloc(n);
  if (!path)
    return NULL;
  if (uv_exepath(path, &n) != 0) {
    free(path);
    return rf_err_fmt("io_error", "cannot read executable path");
  }
  rf_buf b;
  rf_buf_init_unbounded(&b);
  rf_buf_puts(&b, "{\"arch\":");
  rf_jw_cstr(&b, info.machine);
  rf_buf_puts(&b, ",\"os\":");
  rf_jw_cstr(&b, info.sysname);
  rf_buf_puts(&b, ",\"executable\":");
  rf_jw_utf8_lossy(&b, (uint8_t *)path, n);
  rf_buf_putc(&b, '}');
  free(path);
  return rf_ok_from_buf(&b);
}

/* No request queue holds a worker for a second process slot. */
static uv_once_t cmd_cap_once = UV_ONCE_INIT;
static uv_mutex_t cmd_cap_lock;
static unsigned cmd_active, cmd_limit = 8;
static void cmd_cap_init(void) {
  if (uv_mutex_init(&cmd_cap_lock))
    abort();
  const char *s = getenv("ROC_WEB_CMD_JOBS");
  if (s && *s) {
    char *end = NULL;
    unsigned long n = strtoul(s, &end, 10);
    if (!*end && n >= 1 && n <= 128)
      cmd_limit = (unsigned)n;
  }
}
static char *rf_run_admitted_command(const rf_json *req) {
  uv_once(&cmd_cap_once, cmd_cap_init);
  uv_mutex_lock(&cmd_cap_lock);
  if (cmd_active >= cmd_limit) {
    uv_mutex_unlock(&cmd_cap_lock);
    return rf_err_fmt("command_saturated",
                      "all child process slots are in use");
  }
  ++cmd_active;
  uv_mutex_unlock(&cmd_cap_lock);
  char *result = rf_op_cmd_run(req);
  uv_mutex_lock(&cmd_cap_lock);
  --cmd_active;
  uv_mutex_unlock(&cmd_cap_lock);
  return result;
}
#endif
