/*
 * security/caitsith/permission.c
 *
 * Copyright (C) 2005-2012  NTT DATA CORPORATION
 *
 * Version: 0.2.16   2026/09/28
 */

#include "internal.h"

/***** SECTION1: Constants definition *****/

#if LINUX_VERSION_CODE <= KERNEL_VERSION(2, 6, 32)

/*
 * may_open() receives open flags modified by open_to_namei_flags() until
 * 2.6.32. We stop here in case some distributions backported ACC_MODE changes,
 * for we can't determine whether may_open() receives open flags modified by
 * open_to_namei_flags() or not.
 */
#ifdef ACC_MODE
#error ACC_MODE already defined.
#endif
#define ACC_MODE(x) ("\000\004\002\006"[(x)&O_ACCMODE])

#if defined(RHEL_MAJOR) && RHEL_MAJOR == 6
/* RHEL6 passes unmodified flags since 2.6.32-71.14.1.el6 . */
#undef ACC_MODE
#define ACC_MODE(x) ("\004\002\006"[(x)&O_ACCMODE])
#endif

#endif

/* String table for special mount operations. */
static const char * const cs_mounts[CS_MAX_SPECIAL_MOUNT] = {
	[CS_MOUNT_BIND]            = "--bind",
	[CS_MOUNT_MOVE]            = "--move",
	[CS_MOUNT_REMOUNT]         = "--remount",
	[CS_MOUNT_MAKE_UNBINDABLE] = "--make-unbindable",
	[CS_MOUNT_MAKE_PRIVATE]    = "--make-private",
	[CS_MOUNT_MAKE_SLAVE]      = "--make-slave",
	[CS_MOUNT_MAKE_SHARED]     = "--make-shared",
};


#ifdef CONFIG_CAITSITH_CAPABILITY

/*
 * Mapping table from "enum ccs_capability_acl_index" to "enum cs_mac_index".
 */
static const u8 cs_c2mac[CCS_MAX_CAPABILITY_INDEX] = {
	[CCS_USE_ROUTE_SOCKET]  = CS_MAC_USE_NETLINK_SOCKET,
	[CCS_USE_PACKET_SOCKET] = CS_MAC_USE_PACKET_SOCKET,
	[CCS_SYS_REBOOT]        = CS_MAC_USE_REBOOT,
	[CCS_SYS_VHANGUP]       = CS_MAC_USE_VHANGUP,
	[CCS_SYS_SETTIME]       = CS_MAC_SET_TIME,
	[CCS_SYS_NICE]          = CS_MAC_SET_PRIORITY,
	[CCS_SYS_SETHOSTNAME]   = CS_MAC_SET_HOSTNAME,
	[CCS_USE_KERNEL_MODULE] = CS_MAC_USE_KERNEL_MODULE,
	[CCS_SYS_KEXEC_LOAD]    = CS_MAC_USE_NEW_KERNEL,
};

#endif

/* Type of condition argument. */
enum cs_arg_type {
	CS_ARG_TYPE_NONE,
	CS_ARG_TYPE_NUMBER,
	CS_ARG_TYPE_NAME,
	CS_ARG_TYPE_GROUP,
	CS_ARG_TYPE_BITOP,
#ifdef CONFIG_CAITSITH_NETWORK
	CS_ARG_TYPE_IPV4ADDR,
	CS_ARG_TYPE_IPV6ADDR,
#endif
} __packed;

/***** SECTION2: Structure definition *****/

/* Structure for holding inet domain socket's address. */
struct cs_inet_addr_info {
	u16 port;          /* In network byte order. */
	const u8 *address; /* In network byte order. */
	bool is_ipv6;
};

/* Structure for holding unix domain socket's address. */
struct cs_unix_addr_info {
	u8 *addr; /* This may not be '\0' terminated string. */
	unsigned int addr_len;
};

/* Structure for holding socket address. */
struct cs_addr_info {
	u8 operation;
	struct cs_inet_addr_info inet;
	struct cs_unix_addr_info unix0;
};

/* Structure for holding single condition component. */
struct cs_cond_arg {
	enum cs_arg_type type;
	u64 value[2];
	const struct cs_path_info *name;
	const struct cs_group *group;
	struct in6_addr ip[2];
};

/***** SECTION3: Prototype definition section *****/

static bool cs_alphabet_char(const char c);
static bool cs_byte_range(const char *str);
static bool cs_check_entry(struct cs_request_info *r,
			   const struct cs_acl_info *ptr);
static bool cs_condition(struct cs_request_info *r,
			 const struct cs_condition *cond);
static bool cs_file_matches_pattern(const char *filename,
				    const char *filename_end,
				    const char *pattern,
				    const char *pattern_end);
static bool cs_file_matches_pattern2(const char *filename,
				     const char *filename_end,
				     const char *pattern,
				     const char *pattern_end);
static bool cs_number_matches_group(const unsigned long min,
				    const unsigned long max,
				    const struct cs_group *group);
static bool cs_path_matches_pattern(const struct cs_path_info *filename,
				    const struct cs_path_info *pattern);
static bool cs_path_matches_pattern2(const char *f, const char *p);
static bool cs_path_matches_group(const struct cs_path_info *pathname,
				  const struct cs_group *group);
static int cs_chmod_permission(struct dentry *dentry, struct vfsmount *vfsmnt,
			       mode_t mode);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(3, 5, 0)
static int cs_chown_permission(struct dentry *dentry, struct vfsmount *vfsmnt,
			       kuid_t user, kgid_t group);
#else
static int cs_chown_permission(struct dentry *dentry, struct vfsmount *vfsmnt,
			       uid_t user, gid_t group);
#endif
static int cs_chroot_permission(const struct path *path);
static int cs_fcntl_permission(struct file *file, unsigned int cmd,
			       unsigned long arg);
static int cs_ioctl_permission(struct file *filp, unsigned int cmd,
			       unsigned long arg);
static int cs_link_permission(struct dentry *old_dentry,
			      struct dentry *new_dentry, struct vfsmount *mnt);
static int cs_mkdir_permission(struct dentry *dentry, struct vfsmount *mnt,
			       unsigned int mode);
static int cs_mknod_permission(struct dentry *dentry, struct vfsmount *mnt,
			       const unsigned int mode, unsigned int dev);
static int cs_mount_permission(const char *dev_name, const struct path *path,
			       const char *type, unsigned long flags,
			       void *data_page);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 2, 0)
static int cs_move_mount_permission(const struct path *from_path,
				    const struct path *to_path);
#endif
#if LINUX_VERSION_CODE < KERNEL_VERSION(2, 6, 30)
static int cs_open_exec_permission(struct dentry *dentry,
				   struct vfsmount *mnt);
#endif

// FIXME: build will fail for 6 kernels bc LSM_HOOKS_INIT type mismatch, should we remove consts ?
static int cs_mmap_backing_file_permission(const struct vm_area_struct *vma, const struct file *backing_file, const struct file *user_file);
static int cs_mmap_file_permission(const struct file *file, unsigned long prot, unsigned long flags);
static int cs_file_mprotect_permission(const struct vm_area_struct *vma, const unsigned long reqprot __always_unused, const unsigned long prot);
static int cs_mmap_addr_permission(const unsigned long addr);

static int cs_open_permission(const struct path *path, const int flag);
#if LINUX_VERSION_CODE < KERNEL_VERSION(2, 6, 33) && defined(CONFIG_SYSCTL_SYSCALL)
static int cs_sysctl_permission(enum cs_mac_index type,
				const struct cs_path_info *filename);
static int cs_parse_table(int __user *name, int nlen, void __user *oldval,
			  void __user *newval, struct ctl_table *table);
#endif
static int cs_pivot_root_permission(const struct path *old_path,
				    const struct path *new_path);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 19, 0)
static int cs_rename_permission(struct dentry *old_dentry,
				struct dentry *new_dentry,
				struct vfsmount *mnt,
				const unsigned int flags);
#else
static int cs_rename_permission(struct dentry *old_dentry,
				struct dentry *new_dentry,
				struct vfsmount *mnt);
#endif
static int cs_rmdir_permission(struct dentry *dentry, struct vfsmount *mnt);
#if LINUX_VERSION_CODE < KERNEL_VERSION(3, 8, 0)
static int cs_search_binary_handler(struct linux_binprm *bprm,
				    struct pt_regs *regs);
#elif LINUX_VERSION_CODE < KERNEL_VERSION(5, 8, 0)
static int cs_search_binary_handler(struct linux_binprm *bprm);
#endif
static int cs_symlink_permission(struct dentry *dentry,
				 struct vfsmount *mnt, const char *from);
static int cs_truncate_permission(struct dentry *dentry, struct vfsmount *mnt);
static int cs_umount_permission(struct vfsmount *mnt, int flags);
static int cs_unlink_permission(struct dentry *dentry, struct vfsmount *mnt);
#if LINUX_VERSION_CODE < KERNEL_VERSION(2, 6, 30)
static int cs_uselib_permission(struct dentry *dentry, struct vfsmount *mnt);
#endif
static int cs_execute_path(struct linux_binprm *bprm, struct path *path);
static int cs_execute(struct cs_request_info *r);
static int cs_kern_path(const char *pathname, int flags, struct path *path);
static int cs_mkdev_perm(const u8 operation, const struct path *path,
			 const unsigned int mode, unsigned int dev);
static int cs_mount_acl(const char *dev_name, const struct path *dir,
			const char *type, unsigned long flags,
			const char *data);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(2, 6, 33)
static int cs_new_open_permission(struct file *filp);
#else
static int cs_old_open_permission(struct dentry *dentry, struct vfsmount *mnt,
				  const int flag);
#endif
static int cs_path2_perm(const enum cs_mac_index operation,
			 const struct path *path1, const struct path *path2);
static int cs_path_number_perm(const enum cs_mac_index type,
			       const struct path *path, unsigned long number);
static int cs_path_perm(const enum cs_mac_index operation,
			const struct path *path);
static int cs_start_execve(struct linux_binprm *bprm,
			   struct cs_request_info **rp);
#if LINUX_VERSION_CODE <= KERNEL_VERSION(2, 6, 32)
static void cs_clear_open_mode(void);
static void cs_save_open_mode(int mode);
#endif
static void cs_check_auto_domain_transition(void);
void cs_clear_request_info(struct cs_request_info *r);
static void cs_finish_execve(int retval, struct cs_request_info *r);

#ifdef CONFIG_CAITSITH_ENVIRON
static int cs_env_perm(struct cs_request_info *r, const char *name,
		       const char *value);
static int cs_environ(struct cs_request_info *r);
#endif

#ifdef CONFIG_CAITSITH_CAPABILITY
static bool cs_capable(const u8 operation);
static bool cs_kernel_service(void);
static int cs_socket_create_permission(int family, int type, int protocol);
#endif

#ifdef CONFIG_CAITSITH_NETWORK
static bool cs_ip_matches_group(const bool is_ipv6, const u8 *address,
				const struct cs_group *group);
static bool cs_kernel_service(void);
static int cs_socket_bind_permission(struct socket *sock,
				     struct sockaddr *addr, int addr_len);
static int cs_socket_connect_permission(struct socket *sock,
					struct sockaddr *addr, int addr_len);
static int cs_socket_listen_permission(struct socket *sock);
static int cs_socket_post_accept_permission(struct socket *sock,
					    struct socket *newsock);
static int cs_socket_sendmsg_permission(struct socket *sock,
					struct msghdr *msg, int size);
static int cs_check_inet_address(const struct sockaddr *addr,
				 const unsigned int addr_len, const u16 port,
				 struct cs_addr_info *address);
static int cs_check_unix_address(struct sockaddr *addr,
				 const unsigned int addr_len,
				 struct cs_addr_info *address);
static int cs_inet_entry(const struct cs_addr_info *address);
static int cs_unix_entry(const struct cs_addr_info *address);
static u8 cs_sock_family(struct sock *sk);
#endif

#ifdef CONFIG_CAITSITH_NETWORK_RECVMSG
static int cs_socket_post_recvmsg_permission(struct sock *sk,
					     struct sk_buff *skb, int flags);
#endif

#ifdef CONFIG_CAITSITH_PTRACE
static int cs_ptrace_permission(long request, long pid);
#endif
#ifdef CONFIG_CAITSITH_SIGNAL
static int cs_signal_permission(const int sig);
static int cs_signal_permission0(const int pid, const int sig);
static int cs_signal_permission1(pid_t tgid, pid_t pid, int sig);
#endif

#ifdef CONFIG_CAITSITH_GETATTR
static int cs_getattr_permission(struct vfsmount *mnt, struct dentry *dentry);
#endif

#ifdef CONFIG_CAITSITH_EXECUTE_HANDLER
static int cs_try_alt_exec(struct cs_request_info *r);
static void cs_unescape(unsigned char *dest);
#endif

/***** SECTION4: Standalone functions section *****/

#if defined(RHEL_MAJOR) && RHEL_MAJOR == 8 && defined(RHEL_MINOR) && RHEL_MINOR >= 6

/**
 * prepare_binprm - Read the first BINPRM_BUF_SIZE bytes.
 *
 * @bprm: Pointer to "struct linux_binprm".
 *
 * This is not the same with prepare_binprm() in fs/exec.c due to not exported
 * bprm_fill_uid()/security_bprm_repopulate_creds(). I guess that RHBZ#1993665
 * decided to accept a not-yet-upstreamed "exec: Control flow simplifications"
 * feature. But since this path is used by execute_handler, I assume that
 * suid/sgid is not set on programs called via this path.
 */
static int prepare_binprm(struct linux_binprm *bprm)
{
	loff_t pos = 0;

	memset(bprm->buf, 0, BINPRM_BUF_SIZE);
	return kernel_read(bprm->file, bprm->buf, BINPRM_BUF_SIZE, &pos);
}

#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)

/**
 * prepare_binprm - Read the first BINPRM_BUF_SIZE bytes.
 *
 * @bprm: Pointer to "struct linux_binprm".
 *
 * Same with prepare_binprm() in fs/exec.c
 */
static inline int prepare_binprm(struct linux_binprm *bprm)
{
	loff_t pos = 0;

	memset(bprm->buf, 0, BINPRM_BUF_SIZE);
	return kernel_read(bprm->file, bprm->buf, BINPRM_BUF_SIZE, &pos);
}

/**
 * cs_copy_argv - Wrapper for copy_string_kernel().
 *
 * @arg:  String to copy.
 * @bprm: Pointer to "struct linux_binprm".
 *
 * Returns return value of copy_string_kernel().
 */
static inline int cs_copy_argv(const char *arg, struct linux_binprm *bprm)
{
	const int ret = copy_string_kernel(arg, bprm);

	if (ret >= 0)
		bprm->argc++;
	return ret;
}

#elif LINUX_VERSION_CODE >= KERNEL_VERSION(2, 6, 36)

/**
 * cs_copy_argv - Wrapper for copy_strings_kernel().
 *
 * @arg:  String to copy.
 * @bprm: Pointer to "struct linux_binprm".
 *
 * Returns return value of copy_strings_kernel().
 */
static inline int cs_copy_argv(const char *arg, struct linux_binprm *bprm)
{
	const int ret = copy_strings_kernel(1, &arg, bprm);

	if (ret >= 0)
		bprm->argc++;
	return ret;
}

#else

/**
 * cs_copy_argv - Wrapper for copy_strings_kernel().
 *
 * @arg:  String to copy.
 * @bprm: Pointer to "struct linux_binprm".
 *
 * Returns return value of copy_strings_kernel().
 */
static inline int cs_copy_argv(char *arg, struct linux_binprm *bprm)
{
	const int ret = copy_strings_kernel(1, &arg, bprm);

	if (ret >= 0)
		bprm->argc++;
	return ret;
}

#endif

#if LINUX_VERSION_CODE <= KERNEL_VERSION(2, 6, 35)

/**
 * get_fs_root - Get reference on root directory.
 *
 * @fs:   Pointer to "struct fs_struct".
 * @root: Pointer to "struct path".
 *
 * Returns nothing.
 *
 * This is for compatibility with older kernels.
 */
static inline void get_fs_root(struct fs_struct *fs, struct path *root)
{
	read_lock(&fs->lock);
	*root = fs->root;
	path_get(root);
	read_unlock(&fs->lock);
}

#endif

/**
 * cs_put_filesystem - Wrapper for put_filesystem().
 *
 * @fstype: Pointer to "struct file_system_type".
 *
 * Returns nothing.
 *
 * Since put_filesystem() is not exported, I embed put_filesystem() here.
 */
static inline void cs_put_filesystem(struct file_system_type *fstype)
{
	module_put(fstype->owner);
}

/***** SECTION5: Variables definition section *****/

/* The initial domain. */
struct cs_domain_info cs_kernel_domain;

/* The list for "struct cs_domain_info". */
LIST_HEAD(cs_domain_list);

/* The list for ACL policy. */
struct list_head cs_acl_list[CS_MAX_MAC_INDEX];

/* NULL value. */
struct cs_path_info cs_null_name;

/***** SECTION6: Dependent functions section *****/
/* 
	SAFETY: invalid i and r are prevented in cs_domain_attrs_get():
			!(domain_attrs_candidates_ext == NULL && i > 4) and !(i > CS_MAX_DOMAIN_ATTRS) are forced
			on callee's side using domain_attrs_count which is forced to be less or equal to
			CS_MAX_DOMAIN_ATTRS in cs_get_condition() and cs_condition()
*/
// will give name from index i of request_info r
static inline const struct cs_path_info *cs_domain_attr_get_at(const struct cs_request_info *r, const u8 i) {  
	return i < CS_MAX_DOMAIN_ATTRS_STATIC
		? r->domain_attrs_candidates[i]  
		: r->domain_attrs_candidates_ext[i - CS_MAX_DOMAIN_ATTRS_STATIC];  
}

static inline u8 cs_domain_attrs_hash_names(const struct cs_request_info *r) {
	const u8 count = r->domain_attrs_count;
	u32 hash = count;

	for (u8 i = 0; i < r->domain_attrs_count; i++)
		hash = hash * 31 + cs_domain_attr_get_at(r, i)->hash;
	return hash & (CS_MAX_HASH - 1);
}

/**  
 * cs_domain_attrs_find - Find a matching set on a hash bucket.  
 *  
 * @r:      Pointer to "struct cs_request_info" holding candidates.  
 * @hash:   Bucket index into cs_domain_attrs_list[].  
 *  
 * Returns a matching "struct cs_domain_attrs" with a reference taken,  
 * or NULL. Caller holds cs_domain_attrs_lock[@hash].  
 */  
static struct cs_domain_attrs *cs_domain_attrs_find(const struct cs_request_info *r, const u8 hash)
{  
	const u8 count = r->domain_attrs_count;

	struct cs_domain_attrs *a;    
	list_for_each_entry(a, &cs_domain_attrs_list[hash], list) {  
		if (a->len != count)
			continue;

		u8 i;
		for (i = 0; i < count && a->names[i] == cs_domain_attr_get_at(r, i); i++)
			;
		if (i == count && kref_get_unless_zero(&a->ref))
			return a;
	}
	return NULL;
}  

static struct cs_domain_attrs *cs_domain_attrs_get(const struct cs_request_info *r)  {  
	const u8 count = r->domain_attrs_count;
	if (!count)
		return NULL; 
		
	const u8 names_hash = cs_domain_attrs_hash_names(r);
	spinlock_t *l = cs_get_domain_attrs_lock(names_hash);
	struct cs_domain_attrs *a = NULL;
	
	spin_lock(l);
	a = cs_domain_attrs_find(r, names_hash);
	spin_unlock(l);
	/* Return an existing identical attributes set for if there's one */	
	if (a) return a;

	/* Miss: allocate outside the lock (GFP_NOFS may sleep). */  
	struct cs_domain_attrs *new = 
		kzalloc(sizeof(*new) + count * sizeof(new->names[0]), GFP_NOFS);  

	spin_lock(l);
	a = cs_domain_attrs_find(r, names_hash);
	/* Return NULL on OOM / quota exceeded or return just appeared identical attributes set if there's such */
	if (a || !cs_memory_ok(new)) {
		spin_unlock(l);
		kfree(new);
		return a;
	}

	kref_init(&new->ref);
	new->len = count;
	new->names_hash = names_hash;
	for (u8 i = 0; i < count; i++) {  
		new->names[i] = cs_domain_attr_get_at(r, i);  
		atomic_inc(&container_of(new->names[i], struct cs_name, entry)->head.users);  
	}  
	list_add(&new->list, &cs_domain_attrs_list[names_hash]);

	spin_unlock(l);
	return new;
}



/**
 * cs_path_matches_group - Check whether the given pathname matches members of the given pathname group.
 *
 * @pathname: The name of pathname.
 * @group:    Pointer to "struct cs_string_group".
 *
 * Returns true if @pathname matches pathnames in @group, false otherwise.
 *
 * Caller holds cs_read_lock().
 */
static bool cs_path_matches_group(const struct cs_path_info *pathname,
				  const struct cs_group *group)
{
	struct cs_string_group *member;

	list_for_each_entry_srcu(member, &group->member_list, head.list,
				 srcu_read_lock_held(&cs_ss)) {
		if (member->head.is_deleted)
			continue;
		if (!cs_path_matches_pattern(pathname, member->member_name))
			continue;
		return true;
	}
	return false;
}

/**
 * cs_number_matches_group - Check whether the given number matches members of the given number group.
 *
 * @min:   Min number.
 * @max:   Max number.
 * @group: Pointer to "struct cs_number_group".
 *
 * Returns true if @min and @max partially overlaps @group, false otherwise.
 *
 * Caller holds cs_read_lock().
 */
static bool cs_number_matches_group(const unsigned long min,
				    const unsigned long max,
				    const struct cs_group *group)
{
	struct cs_number_group *member;
	bool matched = false;

	list_for_each_entry_srcu(member, &group->member_list, head.list,
				 srcu_read_lock_held(&cs_ss)) {
		if (member->head.is_deleted)
			continue;
		if (min > member->value[1] || max < member->value[0])
			continue;
		matched = true;
		break;
	}
	return matched;
}

/**
 * cs_check_entry - Do permission check.
 * Check acl itself.
 *
 * @r:   Pointer to "struct cs_request_info".
 * @ptr: Pointer to "struct cs_acl_info".
 *
 * Returns true on match, false otherwise.
 *
 * Caller holds cs_read_lock().
 */
static bool cs_check_entry(struct cs_request_info *r,
			   const struct cs_acl_info *ptr)
{
	return !ptr->is_deleted && cs_condition(r, ptr->cond);
}


/**
 * cs_check_entry - Do permission check.
 * Check entries of an acl block.
 *
 * @r:   Pointer to "struct cs_request_info".
 * @ptr: Pointer to "struct cs_acl_info".
 * 
 * Caller checks r->failed_by_oom and holds cs_read_lock().
 */
static void cs_check_acl_block_entries(struct cs_request_info *r, struct cs_acl_info *ptr)  
{  
	struct cs_acl_info *ptr2;  
  
	r->matched_acl = ptr;  
	r->audit = ptr->audit;  
	r->result = CS_MATCHING_UNMATCHED; 
	list_for_each_entry_srcu(ptr2, &ptr->acl_info_list, list, srcu_read_lock_held(&cs_ss))
	{
		r->transition_candidate = NULL;  
		r->handler_path_candidate = NULL;
		r->domain_attrs_count = 0;  
		if (!cs_check_entry(r, ptr2)) {  
			if (unlikely(r->failed_by_oom))  
				return;  
			continue;  
		}  
		if (ptr2->is_deny) {  
			r->result = CS_MATCHING_DENIED;  
			return;  
		}  
		r->result = CS_MATCHING_ALLOWED;  
		/* Set the first matching domain transition entry. */  
		if (r->transition_candidate && !r->transition)  
			r->transition = r->transition_candidate;  
		/* Set the first matching execute handler entry. */  
		if (r->handler_path_candidate && !r->handler_path)  
			r->handler_path = r->handler_path_candidate;  
		// Set the first matching acl groups entry
		// TODO: should be reworked like domains and execute handlers. we should set persistant field there and do allocation in cs_execute.
		// XXX rnt those already the same? get() unites candidates and group_count acts as marker of presence.
		if (r->domain_attrs_count && !r->domain_attrs) {
			r->domain_attrs = cs_domain_attrs_get(r);
			if (unlikely(!r->domain_attrs)) {
				r->failed_by_oom = true;
				return;
			}
		}
		return;
	}
}  

/**
 * cs_check_acl_list - Do permission check.
 * Check acl blocks and their entries.
 *
 * @r: Pointer to "struct cs_request_info".
 *
 * Returns 0 on success, negative value otherwise.
 *
 * Caller holds cs_read_lock().
 */
static int cs_check_acl_list(struct cs_request_info *r)  
{  
	struct cs_acl_info ** const arr =  
		srcu_dereference(cs_acl_blocks_array[r->type], &cs_ss);
	int error = 0;  
  
	r->matched_acl = NULL;  
	for (int i = 0; arr && arr[i]; i++)
	{  
		struct cs_acl_info *ptr = arr[i];  
  
retry:  
		if (!cs_check_entry(r, ptr)) {  
			if (unlikely(r->failed_by_oom))  
				goto oom;  
			continue;  
		}  
		cs_check_acl_block_entries(r, ptr);
		if (unlikely(r->failed_by_oom))
			goto oom;

		error = cs_audit_log(r);  
		r->failed_by_oom = false;  
		if (error == CS_RETRY_REQUEST)  
			goto retry;  
		if (error)  
			break;  
		/* Always allow on first "allow" verdict */
		if (r->result == CS_MATCHING_ALLOWED)  
			break;  
	}  
	return error;
oom:
	/*
	 * If conditions could not be checked due to out of memory,
	 * reject the request with -ENOMEM, for we don't know whether
	 * there was a possibility of matching "deny" lines or not.
	 */
	{
		static unsigned long cs_last_oom;
		const unsigned long oom = ktime_get_real_seconds();

		if (oom != cs_last_oom) {
			cs_last_oom = oom;
			printk(KERN_INFO "CaitSith: Rejecting access request due to out of memory.\n");
		}
	}
	return -ENOMEM;
}

/**
 * cs_check_acl - Do permission check.
 * Wrapper around "cs_check_acl_list()"
 *
 * @r:     Pointer to "struct cs_request_info".
 * @clear: True to cleanup @r before return, false otherwise.
 *
 * Returns 0 on success, negative value otherwise.
 *
 * If "transition=" part was specified to "allow" entries of non "execute" acl
 * but transition to that domain failed due to e.g. memory quota, the current
 * thread will be killed by SIGKILL.
 */
int cs_check_acl(struct cs_request_info *r, const bool clear)
{
	int error;
	const int idx = cs_read_lock();

	error = cs_check_acl_list(r);
	if (r->result == CS_MATCHING_ALLOWED && r->type != CS_MAC_EXECUTE) {
		if (r->transition && !cs_transit_domain(r->transition->name)) {
			printk(KERN_WARNING "ERROR: Unable to transit to '%s' domain.\n", r->transition->name);
			force_sig(SIGKILL);
		}
		// XXX domain_attrs is only materialized in retry: block in cs_check_acl_list. need to address when supporting reset via =NULL.
		else if (r->domain_attrs) {
			/* Ownership moves to the task, make sure cs_clear_request_info() won't drop it */
			cs_transit_domain_attrs(r->domain_attrs);
			r->domain_attrs = NULL;
		}
	}
	cs_read_unlock(idx);
	if (clear)
		cs_clear_request_info(r);
	return error;
}

/**
 * cs_execute - Check permission for "execute".
 *
 * @r: Pointer to "struct cs_request_info".
 *
 * Returns 0 on success, negative value otherwise.
 *
 * Caller holds cs_read_lock().
 */
static int cs_execute(struct cs_request_info *r)
{
	int retval;

	/* Get symlink's dentry/vfsmount. */
	retval = cs_execute_path(r->bprm, &r->obj.path[1]);
	if (retval < 0)
		return retval;
	cs_populate_patharg(r, false);
	if (!r->param.s[1])
		return -ENOMEM;

	/* Check execute permission. */
	r->type = CS_MAC_EXECUTE;
	retval = cs_check_acl(r, false);
	if (retval < 0)
		return retval;
#ifdef CONFIG_CAITSITH_EXECUTE_HANDLER
	/*
	 * Switch to execute handler if matched. To avoid infinite execute
	 * handler loop, don't use execute handler if the current process is
	 * marked as execute handler.
	 */
	if (r->handler_path && r->handler_path != &cs_null_name &&
	    !(cs_current_flags() & CS_TASK_IS_EXECUTE_HANDLER)) {
		retval = cs_try_alt_exec(r);
		if (retval < 0)
			return retval;
	}
#endif

{
	struct cs_security *current_sec = cs_current_security();
	/*
	 * Tell GC that I started execve().
	 * Also, tell open_exec() to check read permission.
	 */
	current_sec->cs_flags |= CS_TASK_IS_IN_EXECVE;

	if (r->domain_attrs_count) {
		cs_transit_domain_attrs(r->domain_attrs);
		r->domain_attrs = NULL; 
	}
}

	if (!r->transition || r->transition == &cs_null_name)
		/* Keep current domain. */
		return 0;
	/*
	 * Make cs_current_security()->cs_flags visible to GC before changing
	 * cs_current_security()->cs_domain_info.
	 */
	smp_wmb();
	/*
	 * Transit to the specified domain.
	 * It will be reverted if execve() failed.
	 */
	if (cs_transit_domain(r->transition->name))
		return 0;
	printk(KERN_WARNING "ERROR: Domain '%s' not ready.\n",
	       r->transition->name);
	return -ENOMEM;
}

#ifdef CONFIG_CAITSITH_EXECUTE_HANDLER

/**
 * cs_unescape - Unescape escaped string.
 *
 * @dest: String to unescape.
 *
 * Returns nothing.
 */
static void cs_unescape(unsigned char *dest)
{
	unsigned char *src = dest;
	unsigned char c;
	unsigned char d;
	unsigned char e;

	while (1) {
		c = *src++;
		if (!c)
			break;
		if (c != '\\') {
			*dest++ = c;
			continue;
		}
		c = *src++;
		if (c < '0' || c > '3')
			break;
		d = *src++;
		if (d < '0' || d > '7')
			break;
		e = *src++;
		if (e < '0' || e > '7')
			break;
		*dest++ = ((c - '0') << 6) + ((d - '0') << 3) + (e - '0');
	}
	*dest = '\0';
}

/**
 * cs_try_alt_exec - Try to start execute handler.
 *
 * @r: Pointer to "struct cs_request_info".
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_try_alt_exec(struct cs_request_info *r)
{
	/*
	 * Contents of modified bprm.
	 * The envp[] in original bprm is moved to argv[] so that
	 * the alternatively executed program won't be affected by
	 * some dangerous environment variables like LD_PRELOAD.
	 *
	 * modified bprm->argc
	 *    = original bprm->argc + original bprm->envc + 7
	 * modified bprm->envc
	 *    = 0
	 *
	 * modified bprm->argv[0]
	 *    = the program's name specified by handler= keyword
	 * modified bprm->argv[1]
	 *    = cs_current_domain()->domainname->name
	 * modified bprm->argv[2]
	 *    = the current process's name
	 * modified bprm->argv[3]
	 *    = the current process's information (e.g. uid/gid).
	 * modified bprm->argv[4]
	 *    = original bprm->filename
	 * modified bprm->argv[5]
	 *    = original bprm->argc in string expression
	 * modified bprm->argv[6]
	 *    = original bprm->envc in string expression
	 * modified bprm->argv[7]
	 *    = original bprm->argv[0]
	 *  ...
	 * modified bprm->argv[bprm->argc + 6]
	 *     = original bprm->argv[bprm->argc - 1]
	 * modified bprm->argv[bprm->argc + 7]
	 *     = original bprm->envp[0]
	 *  ...
	 * modified bprm->argv[bprm->envc + bprm->argc + 6]
	 *     = original bprm->envp[bprm->envc - 1]
	 */
	struct linux_binprm *bprm = r->bprm;
	struct file *filp;
	int retval;
	const int original_argc = bprm->argc;
	const int original_envc = bprm->envc;

	cs_clear_request_info(r);

	/* Close the requested program's dentry. */
	r->obj.path[0].dentry = NULL;
	r->obj.path[0].mnt = NULL;
	r->obj.stat_valid[CS_PATH1] = false;
	r->obj.stat_valid[CS_PATH1_PARENT] = false;
	r->obj.validate_done = false;
	allow_write_access(bprm->file);
	fput(bprm->file);
	bprm->file = NULL;

	/* Invalidate page dump cache. */
	r->dump.page = NULL;

	/* Move envp[] to argv[] */
	bprm->argc += bprm->envc;
	bprm->envc = 0;

	/* Set argv[6] */
	{
		snprintf(r->tmp, CS_EXEC_TMPSIZE - 1, "%d", original_envc);
		retval = cs_copy_argv(r->tmp, bprm);
		if (retval < 0)
			goto out;
	}

	/* Set argv[5] */
	{
		snprintf(r->tmp, CS_EXEC_TMPSIZE - 1, "%d", original_argc);
		retval = cs_copy_argv(r->tmp, bprm);
		if (retval < 0)
			goto out;
	}

	/* Set argv[4] */
	{
		retval = cs_copy_argv(bprm->filename, bprm);
		if (retval < 0)
			goto out;
	}

	/* Set argv[3] */
	{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(3, 5, 0)
		/*
		 * Pass uid/gid seen from current user namespace, for these
		 * values are used by programs in current user namespace in
		 * order to decide whether to execve() or not (rather than by
		 * auditing daemon in init's user namespace).
		 */
		snprintf(r->tmp, CS_EXEC_TMPSIZE - 1,
			 "pid=%d uid=%d gid=%d euid=%d egid=%d suid=%d sgid=%d fsuid=%d fsgid=%d",
			 cs_sys_getpid(),
			 __kuid_val(current_uid()), __kgid_val(current_gid()),
			 __kuid_val(current_euid()),
			 __kgid_val(current_egid()),
			 __kuid_val(current_suid()),
			 __kgid_val(current_sgid()),
			 __kuid_val(current_fsuid()),
			 __kgid_val(current_fsgid()));
#else
		snprintf(r->tmp, CS_EXEC_TMPSIZE - 1,
			 "pid=%d uid=%d gid=%d euid=%d egid=%d suid=%d sgid=%d fsuid=%d fsgid=%d",
			 cs_sys_getpid(),
			 current_uid(), current_gid(), current_euid(),
			 current_egid(), current_suid(), current_sgid(),
			 current_fsuid(), current_fsgid());
#endif
		retval = cs_copy_argv(r->tmp, bprm);
		if (retval < 0)
			goto out;
	}

	/* Set argv[2] */
	{
		char *exe = cs_get_exe();

		if (exe) {
			retval = cs_copy_argv(exe, bprm);
			kfree(exe);
		} else {
			retval = -ENOMEM;
		}
		if (retval < 0)
			goto out;
	}

	/* Set argv[1] */
	{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(2, 6, 36)
		retval = cs_copy_argv(cs_current_domain()->domainname->name,
				      bprm);
#else
		snprintf(r->tmp, CS_EXEC_TMPSIZE - 1, "%s",
			 cs_current_domain()->domainname->name);
		retval = cs_copy_argv(r->tmp, bprm);
#endif
		if (retval < 0)
			goto out;
	}

	/* Set argv[0] */
	{
		struct path root;
		char *cp;
		int root_len;
		int handler_len;

		get_fs_root(current->fs, &root);
		cp = cs_realpath(&root);
		path_put(&root);
		if (!cp) {
			retval = -ENOMEM;
			goto out;
		}
		root_len = strlen(cp);
		retval = strncmp(r->handler_path->name, cp, root_len);
		root_len--;
		kfree(cp);
		if (retval) {
			retval = -ENOENT;
			goto out;
		}
		handler_len = r->handler_path->total_len + 1;
		/* r->handler is released by cs_finish_execve(). */
		r->handler = kmalloc(handler_len, GFP_NOFS);
		if (!r->handler) {
			retval = -ENOMEM;
			goto out;
		}
		/* Adjust root directory for open_exec(). */
		memmove(r->handler, r->handler_path->name + root_len,
			handler_len - root_len);
		cs_unescape(r->handler);
		retval = -ENOENT;
		if (*r->handler != '/')
			goto out;
		retval = cs_copy_argv(r->handler, bprm);
		if (retval < 0)
			goto out;
	}

	/*
	 * OK, now restart the process with execute handler program's dentry.
	 */
	filp = open_exec(r->handler);
	if (IS_ERR(filp)) {
		retval = PTR_ERR(filp);
		goto out;
	}
	r->obj.path[0] = filp->f_path;
	bprm->file = filp;
	bprm->filename = r->handler;
	bprm->interp = bprm->filename;
	retval = prepare_binprm(bprm);
	if (retval < 0)
		goto out;
	cs_populate_patharg(r, true);
	if (!r->param.s[0])
		retval = -ENOMEM;
	else if (cs_pathcmp(r->param.s[0], r->handler_path)) {
		/* Failed to verify execute handler. */
		static u8 counter = 20;

		if (counter) {
			counter--;
			printk(KERN_WARNING "Failed to verify: %s\n",
			       r->handler_path->name);
		}
		retval = -EINVAL;
	}
out:
	return retval;
}

#endif

/**
 * cs_dump_page - Dump a page to buffer.
 *
 * @bprm: Pointer to "struct linux_binprm".
 * @pos:  Location to dump.
 * @dump: Pointer to "struct cs_page_dump".
 *
 * Returns true on success, false otherwise.
 */
bool cs_dump_page(struct linux_binprm *bprm, unsigned long pos,
		  struct cs_page_dump *dump)
{
	struct page *page;
#if defined(CONFIG_MMU) && LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
	int ret;
#endif
	/* dump->data is released by cs_start_execve(). */
	if (!dump->data) {
		dump->data = kzalloc(PAGE_SIZE, GFP_NOFS);
		if (!dump->data)
			return false;
	}
	/* Same with get_arg_page(bprm, pos, 0) in fs/exec.c */
#ifdef CONFIG_MMU
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 5, 0)
	mmap_read_lock(bprm->mm);
	ret = get_user_pages_remote(bprm->mm, pos, 1, FOLL_FORCE, &page, NULL);
	mmap_read_unlock(bprm->mm);
	if (ret <= 0)
		return false;
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
	mmap_read_lock(bprm->mm);
	ret = get_user_pages_remote(bprm->mm, pos, 1, FOLL_FORCE, &page, NULL, NULL);
	mmap_read_unlock(bprm->mm);
	if (ret <= 0)
		return false;
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 9, 0)
	if (get_user_pages_remote(bprm->mm, pos, 1, FOLL_FORCE, &page,
				  NULL, NULL) <= 0)
		return false;
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(4, 10, 0)
	if (get_user_pages_remote(current, bprm->mm, pos, 1, FOLL_FORCE, &page,
				  NULL, NULL) <= 0)
		return false;
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(4, 9, 0)
	if (get_user_pages_remote(current, bprm->mm, pos, 1, FOLL_FORCE, &page,
				  NULL) <= 0)
		return false;
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(4, 4, 168) && LINUX_VERSION_CODE < KERNEL_VERSION(4, 5, 0)
	if (get_user_pages(current, bprm->mm, pos, 1, FOLL_FORCE, &page,
			   NULL) <= 0)
		return false;
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(4, 6, 0)
	if (get_user_pages_remote(current, bprm->mm, pos, 1, 0, 1, &page,
				  NULL) <= 0)
		return false;
#else
	if (get_user_pages(current, bprm->mm, pos, 1, 0, 1, &page, NULL) <= 0)
		return false;
#endif
#else
	page = bprm->page[pos / PAGE_SIZE];
#endif
	if (page != dump->page) {
		const unsigned int offset = pos % PAGE_SIZE;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 0, 0)
		char *kaddr = kmap_local_page(page);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(2, 6, 37)
		char *kaddr = kmap_atomic(page);
#else
		char *kaddr = kmap_atomic(page, KM_USER0);
#endif
		dump->page = page;
		memcpy(dump->data + offset, kaddr + offset,
		       PAGE_SIZE - offset);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 0, 0)
		kunmap_local(kaddr);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(2, 6, 37)
		kunmap_atomic(kaddr);
#else
		kunmap_atomic(kaddr, KM_USER0);
#endif
	}
	/* Same with put_arg_page(page) in fs/exec.c */
#ifdef CONFIG_MMU
	put_page(page);
#endif
	return true;
}

/**
 * cs_start_execve - Prepare for execve() operation.
 *
 * @bprm: Pointer to "struct linux_binprm".
 * @rp:   Pointer to "struct cs_request_info *".
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_start_execve(struct linux_binprm *bprm,
			   struct cs_request_info **rp)
{
	int retval;
	struct cs_security *task;
	struct cs_request_info *r;
	int idx;

#ifndef CONFIG_CAITSITH_OMIT_USERSPACE_LOADER
	if (!cs_policy_loaded)
		caitsith_exports.load_policy(bprm->filename);
#endif
	*rp = NULL;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 18, 0) && LINUX_VERSION_CODE < KERNEL_VERSION(5, 9, 0)
	if (!strcmp(bprm->filename, "none")) {
		/*
		 * Since we can't calculate pathname when called from
		 * call_usermodehelper_setup_file() from fork_usermode_blob(),
		 * skip permission check and suppress domain transition.
		 */
		const char *s = kstrdup_const(bprm->filename, GFP_NOWAIT | __GFP_NOWARN);

		if (s == bprm->filename)
			return 0;
		kfree_const(s);
	}
#endif
	r = kzalloc(sizeof(*r), GFP_NOFS);
	if (!r)
		return -ENOMEM;
	r->tmp = kzalloc(CS_EXEC_TMPSIZE, GFP_NOFS);
	if (!r->tmp) {
		kfree(r);
		return -ENOMEM;
	}
	task = cs_current_security();
	idx = cs_read_lock();
	/* r->dump->data is allocated by cs_dump_page(). */
	r->previous_domain = task->cs_domain_info;
	r->previous_domain_attrs = cs_take_domain_attrs(task->cs_domain_attrs);
	/* Clear manager flag. */
	task->cs_flags &= ~CS_TASK_IS_MANAGER;
	*rp = r;
	r->bprm = bprm;
	r->obj.path[0] = bprm->file->f_path;
	retval = cs_execute(r);
#ifdef CONFIG_CAITSITH_ENVIRON
	if (!retval && bprm->envc)
		retval = cs_environ(r);
#endif
	cs_clear_request_info(r);
	/* Drop refcount obtained by cs_execute_path(). */
	if (r->obj.path[1].dentry) {
		path_put(&r->obj.path[1]);
		r->obj.path[1].dentry = NULL;
	}
	cs_read_unlock(idx);
	kfree(r->tmp);
	r->tmp = NULL;
	kfree(r->dump.data);
	r->dump.data = NULL;
	return retval;
}

/**
 * cs_finish_execve - Clean up execve() operation.
 *
 * @retval: Return code of an execve() operation.
 * @r:      Pointer to "struct cs_request_info".
 *
 * Returns nothing.
 */
static void cs_finish_execve(int retval, struct cs_request_info *r)
{
	struct cs_security *task;

	if (!r)
		return;
	task = cs_current_security();
	if (retval < 0) {
		cs_put_domain_attrs(task->cs_domain_attrs);
		task->cs_domain_attrs = r->previous_domain_attrs; 

		task->cs_domain_info = r->previous_domain;
		/*
		 * Make task->cs_domain_info visible to GC before changing
		 * task->cs_flags.
		 */
		smp_wmb();
	} else {
		cs_put_domain_attrs(r->previous_domain_attrs);

		/* Mark the current process as execute handler. */
		if (r->handler)
			task->cs_flags |= CS_TASK_IS_EXECUTE_HANDLER;
		/* Mark the current process as normal process. */
		else
			task->cs_flags &= ~CS_TASK_IS_EXECUTE_HANDLER;
	}
	/* Tell GC that I finished execve(). */
	task->cs_flags &= ~CS_TASK_IS_IN_EXECVE;
	cs_clear_request_info(r);
	kfree(r->handler);
	kfree(r);
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(3, 8, 0)

/**
 * cs_search_binary_handler - Main routine for do_execve().
 *
 * @bprm: Pointer to "struct linux_binprm".
 * @regs: Pointer to "struct pt_regs".
 *
 * Returns 0 on success, negative value otherwise.
 *
 * Performs permission checks for do_execve() and domain transition.
 * Domain transition by "struct cs_acl_info" will be reverted
 * if do_execve() failed.
 * Garbage collector does not remove "struct cs_domain_info" from
 * cs_domain_list nor kfree("struct cs_domain_info") if the current thread is
 * marked as CS_TASK_IS_IN_EXECVE.
 */
static int cs_search_binary_handler(struct linux_binprm *bprm,
				    struct pt_regs *regs)
{
	struct cs_request_info *r;
	int retval = cs_start_execve(bprm, &r);

	if (!retval)
		retval = search_binary_handler(bprm, regs);
	cs_finish_execve(retval, r);
	return retval;
}

#elif LINUX_VERSION_CODE < KERNEL_VERSION(5, 8, 0)

/**
 * cs_search_binary_handler - Main routine for do_execve().
 *
 * @bprm: Pointer to "struct linux_binprm".
 *
 * Returns 0 on success, negative value otherwise.
 *
 * Performs permission checks for do_execve() and domain transition.
 * Domain transition by "struct cs_acl_info" will be reverted
 * if do_execve() failed.
 * Garbage collector does not remove "struct cs_domain_info" from
 * cs_domain_list nor kfree("struct cs_domain_info") if the current thread is
 * marked as CS_TASK_IS_IN_EXECVE.
 */
static int cs_search_binary_handler(struct linux_binprm *bprm)
{
	struct cs_request_info *r;
	int retval = cs_start_execve(bprm, &r);

	if (!retval)
		retval = search_binary_handler(bprm);
	cs_finish_execve(retval, r);
	return retval;
}

#endif

/**
 * cs_permission_init - Register permission check hooks.
 *
 * Returns nothing.
 */
void __init cs_permission_init(void)
{
#if LINUX_VERSION_CODE <= KERNEL_VERSION(2, 6, 32)
	caitsith_ops.save_open_mode = cs_save_open_mode;
	caitsith_ops.clear_open_mode = cs_clear_open_mode;
	caitsith_ops.open_permission = cs_old_open_permission;
#else
	caitsith_ops.open_permission = cs_new_open_permission;
#endif
	caitsith_ops.mmap_backing_file_permission = cs_mmap_backing_file_permission;
	caitsith_ops.mmap_file_permission = cs_mmap_file_permission;
	caitsith_ops.file_mprotect_permission = cs_file_mprotect_permission;
	caitsith_ops.mmap_addr_permission = cs_mmap_addr_permission;
	caitsith_ops.fcntl_permission = cs_fcntl_permission;
	caitsith_ops.ioctl_permission = cs_ioctl_permission;
	caitsith_ops.chmod_permission = cs_chmod_permission;
	caitsith_ops.chown_permission = cs_chown_permission;
#ifdef CONFIG_CAITSITH_GETATTR
	caitsith_ops.getattr_permission = cs_getattr_permission;
#endif
	caitsith_ops.pivot_root_permission = cs_pivot_root_permission;
	caitsith_ops.chroot_permission = cs_chroot_permission;
	caitsith_ops.umount_permission = cs_umount_permission;
	caitsith_ops.mknod_permission = cs_mknod_permission;
	caitsith_ops.mkdir_permission = cs_mkdir_permission;
	caitsith_ops.rmdir_permission = cs_rmdir_permission;
	caitsith_ops.unlink_permission = cs_unlink_permission;
	caitsith_ops.symlink_permission = cs_symlink_permission;
	caitsith_ops.truncate_permission = cs_truncate_permission;
	caitsith_ops.rename_permission = cs_rename_permission;
	caitsith_ops.link_permission = cs_link_permission;
#if LINUX_VERSION_CODE < KERNEL_VERSION(2, 6, 30)
	caitsith_ops.open_exec_permission = cs_open_exec_permission;
	caitsith_ops.uselib_permission = cs_uselib_permission;
#endif
#if LINUX_VERSION_CODE < KERNEL_VERSION(2, 6, 33) && defined(CONFIG_SYSCTL_SYSCALL)
	caitsith_ops.parse_table = cs_parse_table;
#endif
	caitsith_ops.mount_permission = cs_mount_permission;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 2, 0)
	caitsith_ops.move_mount_permission = cs_move_mount_permission;
#endif
#ifdef CONFIG_CAITSITH_CAPABILITY
	caitsith_ops.capable = cs_capable;
	caitsith_ops.socket_create_permission = cs_socket_create_permission;
#endif
#ifdef CONFIG_CAITSITH_NETWORK
	caitsith_ops.socket_listen_permission = cs_socket_listen_permission;
	caitsith_ops.socket_connect_permission = cs_socket_connect_permission;
	caitsith_ops.socket_bind_permission = cs_socket_bind_permission;
	caitsith_ops.socket_post_accept_permission =
		cs_socket_post_accept_permission;
	caitsith_ops.socket_sendmsg_permission = cs_socket_sendmsg_permission;
#endif
#ifdef CONFIG_CAITSITH_NETWORK_RECVMSG
	caitsith_ops.socket_post_recvmsg_permission =
		cs_socket_post_recvmsg_permission;
#endif
#ifdef CONFIG_CAITSITH_PTRACE
	caitsith_ops.ptrace_permission = cs_ptrace_permission;
#endif
#ifdef CONFIG_CAITSITH_SIGNAL
	caitsith_ops.kill_permission = cs_signal_permission0;
	caitsith_ops.tgkill_permission = cs_signal_permission1;
	caitsith_ops.tkill_permission = cs_signal_permission0;
	caitsith_ops.sigqueue_permission = cs_signal_permission0;
	caitsith_ops.tgsigqueue_permission = cs_signal_permission1;
#endif
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
	caitsith_ops.finish_execve = cs_finish_execve;
	caitsith_ops.start_execve = cs_start_execve;
#else
	caitsith_ops.search_binary_handler = cs_search_binary_handler;
#endif
}

/**
 * cs_kern_path - Wrapper for kern_path().
 *
 * @pathname: Pathname to resolve. Maybe NULL.
 * @flags:    Lookup flags.
 * @path:     Pointer to "struct path".
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_kern_path(const char *pathname, int flags, struct path *path)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(2, 6, 28)
	if (!pathname || kern_path(pathname, flags, path))
		return -ENOENT;
#else
	struct nameidata nd;

	if (!pathname || path_lookup(pathname, flags, &nd))
		return -ENOENT;
	*path = nd.path;
#endif
	return 0;
}

/**
 * cs_execute_path - Get dentry/vfsmount of a program.
 *
 * @bprm: Pointer to "struct linux_binprm".
 * @path: Pointer to "struct path".
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_execute_path(struct linux_binprm *bprm, struct path *path)
{
	/*
	 * Follow symlinks if the requested pathname is on procfs, for
	 * /proc/\$/exe is meaningless.
	 */
	const unsigned int follow =
		(bprm->file->f_path.dentry->d_sb->s_magic == PROC_SUPER_MAGIC)
		? LOOKUP_FOLLOW : 0;
	if (cs_kern_path(bprm->filename, follow, path))
		return -ENOENT;
	return 0;
}

/**
 * cs_mount_acl - Check permission for mount() operation.
 *
 * @dev_name: Name of device file or mount source. Maybe NULL.
 * @dir:      Pointer to "struct path".
 * @type:     Name of filesystem type. Maybe NULL.
 * @flags:    Mount options.
 * @data:     Mount options not in @flags. Maybe NULL.
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_mount_acl(const char *dev_name, const struct path *dir,
			const char *type, unsigned long flags,
			const char *data)
{
	struct cs_request_info r = { };
	struct cs_path_info rtype = { };
	struct cs_path_info rdata = { };
	bool check_dev = false;
	bool check_data = false;
	int error;

	/* Compare fstype in order to determine type of dev_name argument. */
	if (type == cs_mounts[CS_MOUNT_REMOUNT]) {
		/* do_remount() case. */
		if (data && !(dir->mnt->mnt_sb->s_type->fs_flags &
			      FS_BINARY_MOUNTDATA))
			check_data = true;
	} else if (type == cs_mounts[CS_MOUNT_BIND]) {
		/* do_loopback() case. */
		check_dev = true;
	} else if (type == cs_mounts[CS_MOUNT_MAKE_UNBINDABLE] ||
		   type == cs_mounts[CS_MOUNT_MAKE_PRIVATE] ||
		   type == cs_mounts[CS_MOUNT_MAKE_SLAVE] ||
		   type == cs_mounts[CS_MOUNT_MAKE_SHARED]) {
		/* do_change_type() case. */
	} else if (type == cs_mounts[CS_MOUNT_MOVE]) {
		/* do_move_mount() case. */
		check_dev = true;
	} else {
		/* do_new_mount() case. */
		struct file_system_type *fstype;

		if (!type)
			return -EINVAL;
		fstype = get_fs_type(type);
		if (!fstype)
			return -ENODEV;
		if (fstype->fs_flags & FS_REQUIRES_DEV)
			check_dev = true;
		if (data && !(fstype->fs_flags & FS_BINARY_MOUNTDATA))
			check_data = true;
		cs_put_filesystem(fstype);
	}
	/* Start filling arguments. */
	r.type = CS_MAC_MOUNT;
	/* Remember mount options. */
	r.param.i[0] = flags;
	/*
	 * Remember mount point.
	 * r.param.s[1] is calculated from r.obj.path[1] as needed.
	 */
	r.obj.path[1] = *dir;
	/* Remember fstype. */
	rtype.name = cs_encode(type);
	if (!rtype.name)
		return -ENOMEM;
	cs_fill_path_info(&rtype);
	r.param.s[2] = &rtype;
	if (check_data) {
		/* Remember data argument. */
		rdata.name = cs_encode(data);
		if (!rdata.name) {
			error = -ENOMEM;
			goto out;
		}
		cs_fill_path_info(&rdata);
		r.param.s[3] = &rdata;
	}
	if (check_dev) {
		/*
		 * Remember device file or mount source.
		 * r.param.s[0] is calculated from r.obj.path[0] as needed.
		 */
		if (cs_kern_path(dev_name, LOOKUP_FOLLOW, &r.obj.path[0])) {
			error = -ENOENT;
			goto out;
		}
	}
	error = cs_check_acl(&r, false);
	/* Drop refcount obtained by cs_kern_path(). */
	if (check_dev)
		path_put(&r.obj.path[0]);
out:
	kfree(rtype.name);
	kfree(rdata.name);
	cs_clear_request_info(&r);
	return error;
}

/**
 * cs_mount_permission - Check permission for mount() operation.
 *
 * @dev_name:  Name of device file. Maybe NULL.
 * @path:      Pointer to "struct path".
 * @type:      Name of filesystem type. Maybe NULL.
 * @flags:     Mount options.
 * @data_page: Mount options not in @flags. Maybe NULL.
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_mount_permission(const char *dev_name, const struct path *path,
			       const char *type, unsigned long flags,
			       void *data_page)
{
	if ((flags & MS_MGC_MSK) == MS_MGC_VAL)
		flags &= ~MS_MGC_MSK;
	if (flags & MS_REMOUNT) {
		type = cs_mounts[CS_MOUNT_REMOUNT];
		flags &= ~MS_REMOUNT;
	} else if (flags & MS_BIND) {
		type = cs_mounts[CS_MOUNT_BIND];
		flags &= ~MS_BIND;
	} else if (flags & MS_SHARED) {
		if (flags & (MS_PRIVATE | MS_SLAVE | MS_UNBINDABLE))
			return -EINVAL;
		type = cs_mounts[CS_MOUNT_MAKE_SHARED];
		flags &= ~MS_SHARED;
	} else if (flags & MS_PRIVATE) {
		if (flags & (MS_SHARED | MS_SLAVE | MS_UNBINDABLE))
			return -EINVAL;
		type = cs_mounts[CS_MOUNT_MAKE_PRIVATE];
		flags &= ~MS_PRIVATE;
	} else if (flags & MS_SLAVE) {
		if (flags & (MS_SHARED | MS_PRIVATE | MS_UNBINDABLE))
			return -EINVAL;
		type = cs_mounts[CS_MOUNT_MAKE_SLAVE];
		flags &= ~MS_SLAVE;
	} else if (flags & MS_UNBINDABLE) {
		if (flags & (MS_SHARED | MS_PRIVATE | MS_SLAVE))
			return -EINVAL;
		type = cs_mounts[CS_MOUNT_MAKE_UNBINDABLE];
		flags &= ~MS_UNBINDABLE;
	} else if (flags & MS_MOVE) {
		type = cs_mounts[CS_MOUNT_MOVE];
		flags &= ~MS_MOVE;
	}
	/*
	 * do_mount() terminates data_page with '\0' if data_page != NULL.
	 * Therefore, it is safe to pass data_page argument to cs_mount_acl()
	 * as "const char *" rather than "void *".
	 */
	cs_check_auto_domain_transition();
	return cs_mount_acl(dev_name, path, type, flags, data_page);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 2, 0)
/**
 * cs_move_mount_permission - Check permission for move_mount() operation.
 *
 * @from_path: Pointer to "struct path".
 * @to_path:   Pointer to "struct path".
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_move_mount_permission(const struct path *from_path,
				    const struct path *to_path)
{
	struct cs_request_info r = { };
	struct cs_path_info rtype;

	cs_check_auto_domain_transition();
	r.obj.path[0] = *from_path;
	r.obj.path[1] = *to_path;
	r.type = CS_MAC_MOUNT;
	rtype.name = cs_mounts[CS_MOUNT_MOVE];
	cs_fill_path_info(&rtype);
	r.param.s[2] = &rtype;
	/* r.param.i[0] = 0; */
	return cs_check_acl(&r, true);
}
#endif

#if LINUX_VERSION_CODE <= KERNEL_VERSION(2, 6, 32)

/**
 * cs_save_open_mode - Remember original flags passed to sys_open().
 *
 * @mode: Flags passed to sys_open().
 *
 * Returns nothing.
 *
 * TOMOYO does not check "file write" if open(path, O_TRUNC | O_RDONLY) was
 * requested because write() is not permitted. Instead, TOMOYO checks
 * "file truncate" if O_TRUNC is passed.
 *
 * TOMOYO does not check "file read" and "file write" if open(path, 3) was
 * requested because read()/write() are not permitted. Instead, TOMOYO checks
 * "file ioctl" when ioctl() is requested.
 */
static void cs_save_open_mode(int mode)
{
	if ((mode & 3) == 3)
		cs_current_security()->cs_flags |= CS_OPEN_FOR_IOCTL_ONLY;
}

/**
 * cs_clear_open_mode - Forget original flags passed to sys_open().
 *
 * Returns nothing.
 */
static void cs_clear_open_mode(void)
{
	cs_current_security()->cs_flags &= ~CS_OPEN_FOR_IOCTL_ONLY;
}

#endif

/**
 * cs_open_permission - Check permission for "read" and "write".
 *
 * @path: Pointer to "struct path".
 * @flag: Flags for open().
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_open_permission(const struct path *path, const int flag)
{
	struct cs_request_info r = { };
	const u32 cs_flags = cs_current_flags();
#if LINUX_VERSION_CODE >= KERNEL_VERSION(2, 6, 33)
	const u8 acc_mode = (flag & 3) == 3 ? 0 : ACC_MODE(flag);
#else
	const u8 acc_mode = (cs_flags & CS_OPEN_FOR_IOCTL_ONLY) ? 0 :
		ACC_MODE(flag);
#endif
	int error = 0;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 8, 0)
	if ((flag & __FMODE_EXEC) && !(cs_flags & CS_TASK_IS_IN_EXECVE))
		return 0;
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(2, 6, 30)
	if (current->in_execve && !(cs_flags & CS_TASK_IS_IN_EXECVE))
		return 0;
#endif
#ifndef CONFIG_CAITSITH_READDIR
	if (d_is_dir(path->dentry))
		return 0;
#endif
	r.obj.path[0] = *path;
	if (!(cs_flags & CS_TASK_IS_IN_EXECVE))
		cs_check_auto_domain_transition();
	if (acc_mode & MAY_READ) {
		r.type = CS_MAC_READ;
		error = cs_check_acl(&r, false);
	}
	if (!error && (acc_mode & MAY_WRITE)) {
		r.type = (flag & O_APPEND) ? CS_MAC_APPEND : CS_MAC_WRITE;
		error = cs_check_acl(&r, false);
	}
#if LINUX_VERSION_CODE <= KERNEL_VERSION(2, 6, 32)
	if (!error && (flag & O_TRUNC)) {
		r.type = CS_MAC_TRUNCATE;
		error = cs_check_acl(&r, false);
	}
#endif
	cs_clear_request_info(&r);
	return error;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(2, 6, 33)

/**
 * cs_new_open_permission - Check permission for "read" and "write".
 *
 * @filp: Pointer to "struct file".
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_new_open_permission(struct file *filp)
{
	return cs_open_permission(&filp->f_path, filp->f_flags);
}

#else

/**
 * cs_old_open_permission - Check permission for "read" and "write".
 *
 * @dentry: Pointer to "struct dentry".
 * @mnt:    Pointer to "struct vfsmount". Maybe NULL.
 * @flag:   Flags for open().
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_old_open_permission(struct dentry *dentry, struct vfsmount *mnt,
				  const int flag)
{
	struct path path = { .mnt = mnt, .dentry = dentry };

	return cs_open_permission(&path, flag);
}

#endif

/**
 * cs_mmap_addr_permission - Check permission for "use_map_low".
 *
 * @addr: Memory address being mapped.
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_mmap_addr_permission(const unsigned long addr) {

	int error = 0;

	if (!cs_kernel_service() && addr < CONFIG_CAITSITH_MMAP_MIN_ADDR) {
		struct cs_request_info r = { };
		r.type = CS_MAC_MAP_LOW;
		r.param.i[0] = addr;
		error = cs_check_acl(&r, false);
		cs_clear_request_info(&r);
	}
	return error;
}

/**
 * cs_mmap_file_shared_acl - Check "read"/"write"/"execute" permissions for shared file "map".
 *
 * @path: Path being checked.
 * @prot: Value of "prot=".
 * @mprotect: Whether this operation is mprotect.
 *
 * Returns 0 on success, negative value otherwise.
 */
static inline int cs_mmap_file_shared_acl(const struct path path, const unsigned long prot, const bool mprotect)
{
	int error = 0;
	struct cs_request_info r = { };
	//TODO: hint that actiom is triggered by mmap/mprotect

	r.obj.path[0] = path;

	/* CS_MAC_READ check is redundant for mprotect() */
	if (!mprotect && (prot & PROT_READ)) {
		r.type = CS_MAC_READ;
		error = cs_check_acl(&r, false);
	} 
	if (!error && (prot & PROT_WRITE)) {
		r.type = CS_MAC_WRITE;
		error = cs_check_acl(&r, false);		
	}
	if (!error && (prot & PROT_EXEC)) {
		r.type = CS_MAC_EXECUTE;
		error = cs_check_acl(&r, false);
	}
	
	cs_clear_request_info(&r);
	return error;
} 

/**
 * cs_mmap_acl - Check permission for "map" and "map_anon".
 *
 * @file: File being checked, NULL for anonymous mmap/mprotect.
 * @user_file: User-facing file being checked, NULL for non-backing @file.
 * @mprotect: Whether this operation is mprotect.
 * @shared: Whether this operation is shared mmap/mprotect.
 * @prot: Value of "prot=".
 * @vma_type: Value of "vma=".
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_mmap_acl(const struct file *file, 
						const struct path *user_file_path,
						const bool mprotect,
						const bool shared,
						const unsigned long prot,
						const enum cs_memory_types vma_type)
{
	int error = 0;
	struct cs_request_info r = { };

	cs_check_auto_domain_transition();

	r.param.i[0] = mprotect;
	r.param.i[1] = prot;
	// XXX i[] params are always zero-initialized (=0 matches), we cant yet make matching impossible.	
	r.param.i[2] = vma_type; 

	/* Anonymous mmap/mprotect */
	if (!file) {
		r.type = CS_MAC_MAP_ANON;
		goto check;
	}

	/* File-backed mmap/mprotect */
	const bool overlaying = (user_file_path != NULL);

	const struct path user_path = overlaying ? *user_file_path : file->f_path;
	const struct path backing_path = file->f_path;
	/* 
		Put user and backing files to path[] slots for private mmap/mprotect,
		those are always equal on non-overlay filesystems.
	*/
	r.type = CS_MAC_MAP;
	r.obj.path[0] = user_path;
	r.obj.path[1] = backing_path;

	if (shared) {
		error = cs_mmap_file_shared_acl(user_path, prot, mprotect);
		if (!overlaying)
			return error;
		error = error ? error : cs_mmap_file_shared_acl(backing_path, prot, mprotect);	
	}

check:
	error = error ? error : cs_check_acl(&r, false);
	cs_clear_request_info(&r);
	return error;
}


/**
 * cs_mmap_backing_file_permission - Check "map"/"map_anon" permissions for file-backed mmap/mprotect on overlay filesystems.
 *
 * @vma: Ready vma_area_struct, @vma->vm_file is always mapped to backing file.
 * @backing_file: Backing file.
 * @backing_file: User-facing file.
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_mmap_backing_file_permission(const struct vm_area_struct *vma, const struct file *backing_file, const struct file *user_file)
{
	unsigned long prot = 0;

	// XXX vm_flags can over-report over reqprot. we should remember that we're checking granted prots instead of requested
	
	/* translate vm_flags perms into PROT perms */
	if (vma->vm_flags & VM_READ) prot |= PROT_READ;
	if (vma->vm_flags & VM_WRITE) prot |= PROT_WRITE;
	if (vma->vm_flags & VM_EXEC) prot |= PROT_EXEC;

	return cs_mmap_acl(backing_file, &user_file->f_path, false,
						vma->vm_flags & VM_SHARED,
						prot, CS_MEMORY_OTHER); 
}


/*  
	XXX 7.x-kernel-specific, older kernels had different signature. 
	we could pass "reqprot" there in lsm2caitsith  for older kernels 
*/
/**
 * cs_mmap_file_permission - Check "map"/"map_anon" permissions for mmap/mprotect.
 *
 * @file: File being checked. Maybe NULL.
 * @prot: Value of "prot=".
 * @flags: Flags for this mmap/mprotect.
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_mmap_file_permission(const struct file *file, unsigned long prot, unsigned long flags)
{	
	const unsigned long type = flags & MAP_TYPE;

	// XXX MAP_SHARED_VALIDATE is 4.15+
	return cs_mmap_acl(file, NULL, false,
						(type == MAP_SHARED || type == MAP_SHARED_VALIDATE),
						prot, CS_MEMORY_OTHER);
}

/**
 * cs_file_mprotect_permission - Check "map"/"map_anon" permissions for mprotect on overlay filesystems.
 *								 No special-casing for READ_IMPLIES_EXEC systems.
 *
 * @vma: Ready vma_area_struct, @vma->vm_file is always mapped to backing file.
 * @prot: Value of "prot=".
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_file_mprotect_permission(const struct vm_area_struct *vma, const unsigned long reqprot __always_unused, const unsigned long prot)
{
	const bool setting_exec = (prot & PROT_EXEC) && !(vma->vm_flags & VM_EXEC);

	const struct file *file = vma->vm_file;
	const struct path *user_file_path = NULL;

	enum cs_memory_types vma_type = CS_MEMORY_NONE;


	/* 
		Available values for vma_type:
			file mprotect: CS_MEMORY_OTHER_COW
			anonymous +X mprotect: CS_MEMORY_STACK, CS_MEMORY_HEAP
			both: CS_MEMORY_OTHER
			anonymous non-+X mprotect: none
	*/
	if (file) {
		// XXX FMODE_BACKING is 6.7+
		user_file_path = (file->f_mode & FMODE_BACKING) ? backing_file_user_path(file) : NULL;
		
		if (setting_exec) {
			if (vma->anon_vma)
				vma_type = CS_MEMORY_OTHER_COW;
			else
				vma_type = CS_MEMORY_OTHER;
		}
	} else {
		/* Only expose vma_type for anonymous mprotect on +X */
		if (setting_exec) {
			/*	
				We're not using vm_is_initial_heap() because its broken on no-heap systems. 
				See security/selinux/hooks.c for details 
			*/
			if (vma->vm_start >= vma->vm_mm->start_brk && vma->vm_end <= vma->vm_mm->brk)
				vma_type = CS_MEMORY_HEAP;
			// vma_is_* are 6.4+ helpers
			else if (vma_is_initial_stack(vma) || vma_is_stack_for_current(vma))
				vma_type = CS_MEMORY_STACK;
			else
				vma_type = CS_MEMORY_OTHER;
		}
	}
	
	return cs_mmap_acl(file, user_file_path, true,
						vma->vm_flags & VM_SHARED,
						prot, vma_type);
}


/**
 * cs_path_perm - Check permission for "unlink", "rmdir", "truncate", "append", "getattr" and "chroot".
 *
 * @operation: One of values in "enum cs_mac_index".
 * @path:      Pointer to "struct dentry".
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_path_perm(const enum cs_mac_index operation,
			const struct path *path)
{
	struct cs_request_info r = { };

	cs_check_auto_domain_transition();
	r.type = operation;
	r.obj.path[0] = *path;
	return cs_check_acl(&r, true);
}

/**
 * cs_mkdev_perm - Check permission for "mkblock" and "mkchar".
 *
 * @operation: Type of operation. (CS_MAC_MKCHAR or CS_MAC_MKBLOCK)
 * @path:      Pointer to "struct path".
 * @mode:      Create mode.
 * @dev:       Device number.
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_mkdev_perm(const u8 operation, const struct path *path,
			 const unsigned int mode, unsigned int dev)
{
	struct cs_request_info r = { };

	cs_check_auto_domain_transition();
	r.obj.path[0] = *path;
	dev = new_decode_dev(dev);
	r.type = operation;
	r.param.i[0] = mode;
	r.param.i[1] = MAJOR(dev);
	r.param.i[2] = MINOR(dev);
	return cs_check_acl(&r, true);
}

/**
 * cs_path2_perm - Check permission for "rename", "link" and "pivot_root".
 *
 * @operation: One of values in "enum cs_mac_index".
 * @path1:     Pointer to "struct path".
 * @path2:     Pointer to "struct path".
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_path2_perm(const enum cs_mac_index operation,
			 const struct path *path1, const struct path *path2)
{
	struct cs_request_info r = { };

	cs_check_auto_domain_transition();
	r.type = operation;
	r.obj.path[0] = *path1;
	r.obj.path[1] = *path2;
	return cs_check_acl(&r, true);
}

/**
 * cs_symlink_permission - Check permission for "symlink".
 *
 * @dentry: Pointer to "struct dentry".
 * @mnt:    Pointer to "struct vfsmount". Maybe NULL.
 * @target: Content of symlink.
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_symlink_permission(struct dentry *dentry, struct vfsmount *mnt,
				 const char *target)
{
	struct cs_request_info r = { };

	cs_check_auto_domain_transition();
	r.type = CS_MAC_SYMLINK;
	r.obj.path[0].dentry = dentry;
	r.obj.path[0].mnt = mnt;
	r.obj.pathname[1].name = cs_encode(target);
	if (!r.obj.pathname[1].name)
		return -ENOMEM;
	cs_fill_path_info(&r.obj.pathname[1]);
	r.param.s[1] = &r.obj.pathname[1];
	return cs_check_acl(&r, true);
}

/**
 * cs_path_number_perm - Check permission for "create", "mkdir", "mkfifo", "mksock", "ioctl", "chmod", "chown", "chgrp" and "unmount".
 *
 * @type:   One of values in "enum cs_mac_index".
 * @path:   Pointer to "struct path".
 * @number: Number.
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_path_number_perm(const enum cs_mac_index type,
			       const struct path *path, unsigned long number)
{
	struct cs_request_info r = { };

	cs_check_auto_domain_transition();
	r.type = type;
	r.obj.path[0] = *path;
	r.param.i[0] = number;
	return cs_check_acl(&r, true);
}

/**
 * cs_ioctl_permission - Check permission for "ioctl".
 *
 * @filp: Pointer to "struct file".
 * @cmd:  Ioctl command number.
 * @arg:  Param for @cmd.
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_ioctl_permission(struct file *filp, unsigned int cmd,
			       unsigned long arg)
{
	return cs_path_number_perm(CS_MAC_IOCTL, &filp->f_path, cmd);
}

/**
 * cs_chmod_permission - Check permission for "chmod".
 *
 * @dentry: Pointer to "struct dentry".
 * @vfsmnt: Pointer to "struct vfsmount". Maybe NULL.
 * @mode:   Mode.
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_chmod_permission(struct dentry *dentry, struct vfsmount *vfsmnt,
			       mode_t mode)
{
	struct path path = { .mnt = vfsmnt, .dentry = dentry };

	return cs_path_number_perm(CS_MAC_CHMOD, &path, mode & S_IALLUGO);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(3, 5, 0)

/**
 * cs_chown_permission - Check permission for "chown/chgrp".
 *
 * @dentry: Pointer to "struct dentry".
 * @vfsmnt: Pointer to "struct vfsmount". Maybe NULL.
 * @user:   User ID.
 * @group:  Group ID.
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_chown_permission(struct dentry *dentry, struct vfsmount *vfsmnt,
			       kuid_t user, kgid_t group)
{
	int error = 0;
	struct path path = { .mnt = vfsmnt, .dentry = dentry };

	if (uid_valid(user))
		error = cs_path_number_perm(CS_MAC_CHOWN, &path,
					    from_kuid(&init_user_ns, user));
	if (!error && gid_valid(group))
		error = cs_path_number_perm(CS_MAC_CHGRP, &path,
					    from_kgid(&init_user_ns, group));
	return error;
}

#else

/**
 * cs_chown_permission - Check permission for "chown/chgrp".
 *
 * @dentry: Pointer to "struct dentry".
 * @vfsmnt: Pointer to "struct vfsmount". Maybe NULL.
 * @user:   User ID.
 * @group:  Group ID.
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_chown_permission(struct dentry *dentry, struct vfsmount *vfsmnt,
			       uid_t user, gid_t group)
{
	int error = 0;
	struct path path = { .mnt = vfsmnt, .dentry = dentry };

	if (user == (uid_t) -1 && group == (gid_t) -1)
		return 0;
	if (user != (uid_t) -1)
		error = cs_path_number_perm(CS_MAC_CHOWN, &path, user);
	if (!error && group != (gid_t) -1)
		error = cs_path_number_perm(CS_MAC_CHGRP, &path, group);
	return error;
}

#endif

/**
 * cs_fcntl_permission - Check permission for changing O_APPEND flag.
 *
 * @file: Pointer to "struct file".
 * @cmd:  Command number.
 * @arg:  Value for @cmd.
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_fcntl_permission(struct file *file, unsigned int cmd,
			       unsigned long arg)
{
	if (!(cmd == F_SETFL && ((arg ^ file->f_flags) & O_APPEND)))
		return 0;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(2, 6, 33)
	return cs_open_permission(&file->f_path, O_WRONLY | (arg & O_APPEND));
#elif defined(RHEL_MAJOR) && RHEL_MAJOR == 6
	return cs_open_permission(&file->f_path, O_WRONLY | (arg & O_APPEND));
#else
	return cs_open_permission(&file->f_path,
				  (O_WRONLY + 1) | (arg & O_APPEND));
#endif
}

/**
 * cs_pivot_root_permission - Check permission for pivot_root().
 *
 * @old_path: Pointer to "struct path".
 * @new_path: Pointer to "struct path".
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_pivot_root_permission(const struct path *old_path,
				    const struct path *new_path)
{
	return cs_path2_perm(CS_MAC_PIVOT_ROOT, new_path, old_path);
}

/**
 * cs_chroot_permission - Check permission for chroot().
 *
 * @path: Pointer to "struct path".
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_chroot_permission(const struct path *path)
{
	return cs_path_perm(CS_MAC_CHROOT, path);
}

/**
 * cs_umount_permission - Check permission for unmount.
 *
 * @mnt:   Pointer to "struct vfsmount".
 * @flags: Unmount flags.
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_umount_permission(struct vfsmount *mnt, int flags)
{
	struct path path = { .mnt = mnt, .dentry = mnt->mnt_root };

	return cs_path_number_perm(CS_MAC_UMOUNT, &path, flags);
}

/**
 * cs_mknod_permission - Check permission for vfs_mknod().
 *
 * @dentry: Pointer to "struct dentry".
 * @mnt:    Pointer to "struct vfsmount". Maybe NULL.
 * @mode:   Device type and permission.
 * @dev:    Device number for block or character device.
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_mknod_permission(struct dentry *dentry, struct vfsmount *mnt,
			       const unsigned int mode, unsigned int dev)
{
	int error = 0;
	const unsigned int perm = mode & S_IALLUGO;
	struct path path = { .mnt = mnt, .dentry = dentry };

	switch (mode & S_IFMT) {
	case S_IFCHR:
		error = cs_mkdev_perm(CS_MAC_MKCHAR, &path, perm, dev);
		break;
	case S_IFBLK:
		error = cs_mkdev_perm(CS_MAC_MKBLOCK, &path, perm, dev);
		break;
	case S_IFIFO:
		error = cs_path_number_perm(CS_MAC_MKFIFO, &path, perm);
		break;
	case S_IFSOCK:
		error = cs_path_number_perm(CS_MAC_MKSOCK, &path, perm);
		break;
	case 0:
	case S_IFREG:
		error = cs_path_number_perm(CS_MAC_CREATE, &path, perm);
		break;
	}
	return error;
}

/**
 * cs_mkdir_permission - Check permission for vfs_mkdir().
 *
 * @dentry: Pointer to "struct dentry".
 * @mnt:    Pointer to "struct vfsmount". Maybe NULL.
 * @mode:   Create mode.
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_mkdir_permission(struct dentry *dentry, struct vfsmount *mnt,
			       unsigned int mode)
{
	struct path path = { .mnt = mnt, .dentry = dentry };

	return cs_path_number_perm(CS_MAC_MKDIR, &path, mode & S_IALLUGO);
}

/**
 * cs_rmdir_permission - Check permission for vfs_rmdir().
 *
 * @dentry: Pointer to "struct dentry".
 * @mnt:    Pointer to "struct vfsmount". Maybe NULL.
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_rmdir_permission(struct dentry *dentry, struct vfsmount *mnt)
{
	struct path path = { .mnt = mnt, .dentry = dentry };

	return cs_path_perm(CS_MAC_RMDIR, &path);
}

/**
 * cs_unlink_permission - Check permission for vfs_unlink().
 *
 * @dentry: Pointer to "struct dentry".
 * @mnt:    Pointer to "struct vfsmount". Maybe NULL.
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_unlink_permission(struct dentry *dentry, struct vfsmount *mnt)
{
	struct path path = { .mnt = mnt, .dentry = dentry };

	return cs_path_perm(CS_MAC_UNLINK, &path);
}

#ifdef CONFIG_CAITSITH_GETATTR

/**
 * cs_getattr_permission - Check permission for vfs_getattr().
 *
 * @mnt:    Pointer to "struct vfsmount". Maybe NULL.
 * @dentry: Pointer to "struct dentry".
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_getattr_permission(struct vfsmount *mnt, struct dentry *dentry)
{
	struct path path = { .mnt = mnt, .dentry = dentry };

	return cs_path_perm(CS_MAC_GETATTR, &path);
}

#endif

/**
 * cs_truncate_permission - Check permission for notify_change().
 *
 * @dentry: Pointer to "struct dentry".
 * @mnt:    Pointer to "struct vfsmount". Maybe NULL.
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_truncate_permission(struct dentry *dentry, struct vfsmount *mnt)
{
	struct path path = { .mnt = mnt, .dentry = dentry };

	return cs_path_perm(CS_MAC_TRUNCATE, &path);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 19, 0)
/**
 * cs_rename_permission - Check permission for vfs_rename().
 *
 * @old_dentry: Pointer to "struct dentry".
 * @new_dentry: Pointer to "struct dentry".
 * @mnt:        Pointer to "struct vfsmount". Maybe NULL.
 * @flags:      Rename flags.
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_rename_permission(struct dentry *old_dentry,
				struct dentry *new_dentry,
				struct vfsmount *mnt,
				const unsigned int flags)
{
	struct path old = { .mnt = mnt, .dentry = old_dentry };
	struct path new = { .mnt = mnt, .dentry = new_dentry };

	if (flags & RENAME_EXCHANGE) {
		const int err = cs_path2_perm(CS_MAC_RENAME, &new, &old);

		if (err)
			return err;
	}
	return cs_path2_perm(CS_MAC_RENAME, &old, &new);
}
#else
/**
 * cs_rename_permission - Check permission for vfs_rename().
 *
 * @old_dentry: Pointer to "struct dentry".
 * @new_dentry: Pointer to "struct dentry".
 * @mnt:        Pointer to "struct vfsmount". Maybe NULL.
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_rename_permission(struct dentry *old_dentry,
				struct dentry *new_dentry,
				struct vfsmount *mnt)
{
	struct path old = { .mnt = mnt, .dentry = old_dentry };
	struct path new = { .mnt = mnt, .dentry = new_dentry };

	return cs_path2_perm(CS_MAC_RENAME, &old, &new);
}
#endif

/**
 * cs_link_permission - Check permission for vfs_link().
 *
 * @old_dentry: Pointer to "struct dentry".
 * @new_dentry: Pointer to "struct dentry".
 * @mnt:        Pointer to "struct vfsmount". Maybe NULL.
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_link_permission(struct dentry *old_dentry,
			      struct dentry *new_dentry, struct vfsmount *mnt)
{
	struct path old = { .mnt = mnt, .dentry = old_dentry };
	struct path new = { .mnt = mnt, .dentry = new_dentry };

	return cs_path2_perm(CS_MAC_LINK, &old, &new);
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(2, 6, 30)

/**
 * cs_open_exec_permission - Check permission for open_exec().
 *
 * @dentry: Pointer to "struct dentry".
 * @mnt:    Pointer to "struct vfsmount".
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_open_exec_permission(struct dentry *dentry, struct vfsmount *mnt)
{
	struct path path = { .mnt = mnt, .dentry = dentry };

	return (cs_current_flags() & CS_TASK_IS_IN_EXECVE) ?
		cs_open_permission(&path, O_RDONLY + 1) : 0;
}

/**
 * cs_uselib_permission - Check permission for sys_uselib().
 *
 * @dentry: Pointer to "struct dentry".
 * @mnt:    Pointer to "struct vfsmount".
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_uselib_permission(struct dentry *dentry, struct vfsmount *mnt)
{
	struct path path = { .mnt = mnt, .dentry = dentry };

	return cs_open_permission(&path, O_RDONLY + 1);
}

#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(2, 6, 33) && defined(CONFIG_SYSCTL_SYSCALL)

/**
 * cs_sysctl_permission - Check permission for sysctl operation.
 *
 * @type:     One of values in "enum cs_mac_index".
 * @filename: Filename to check.
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_sysctl_permission(enum cs_mac_index type,
				const struct cs_path_info *filename)
{
	struct cs_request_info r = { };

	r.type = type;
	r.param.s[0] = filename;
	return cs_check_acl(&r, true);
}

/**
 * cs_parse_table - Check permission for parse_table().
 *
 * @name:   Pointer to "int __user".
 * @nlen:   Number of elements in @name.
 * @oldval: Pointer to "void __user".
 * @newval: Pointer to "void __user".
 * @table:  Pointer to "struct ctl_table".
 *
 * Returns 0 on success, negative value otherwise.
 *
 * Note that this function is racy because this function checks values in
 * userspace memory which could be changed after permission check.
 */
static int cs_parse_table(int __user *name, int nlen, void __user *oldval,
			  void __user *newval, struct ctl_table *table)
{
	int n;
	int error = -ENOMEM;
	int op = 0;
	struct cs_path_info buf;
	char *buffer = NULL;

	if (oldval)
		op |= 004;
	if (newval)
		op |= 002;
	if (!op) /* Neither read nor write */
		return 0;
	buffer = kmalloc(PAGE_SIZE, GFP_NOFS);
	if (!buffer)
		goto out;
	snprintf(buffer, PAGE_SIZE - 1, "proc:/sys");
repeat:
	if (!nlen) {
		error = -ENOTDIR;
		goto out;
	}
	if (get_user(n, name)) {
		error = -EFAULT;
		goto out;
	}
	for ( ; table->ctl_name || table->procname; table++) {
		int pos;
		const char *cp;

		if (!n || n != table->ctl_name)
			continue;
		pos = strlen(buffer);
		cp = table->procname;
		error = -ENOMEM;
		if (cp) {
			int len = strlen(cp);

			if (len + 2 > PAGE_SIZE - 1)
				goto out;
			buffer[pos++] = '/';
			memmove(buffer + pos, cp, len + 1);
		} else {
			/* Assume nobody assigns "=\$=" for procname. */
			snprintf(buffer + pos, PAGE_SIZE - pos - 1,
				 "/=%d=", table->ctl_name);
			if (!memchr(buffer, '\0', PAGE_SIZE - 2))
				goto out;
		}
		if (!table->child)
			goto no_child;
		name++;
		nlen--;
		table = table->child;
		goto repeat;
no_child:
		/* printk("sysctl='%s'\n", buffer); */
		buf.name = cs_encode(buffer);
		if (!buf.name)
			goto out;
		cs_fill_path_info(&buf);
		if (op & MAY_READ)
			error = cs_sysctl_permission(CS_MAC_READ, &buf);
		else
			error = 0;
		if (!error && (op & MAY_WRITE))
			error = cs_sysctl_permission(CS_MAC_WRITE,
						     &buf);
		kfree(buf.name);
		goto out;
	}
	error = -ENOTDIR;
out:
	kfree(buffer);
	return error;
}

#endif

#ifdef CONFIG_CAITSITH_NETWORK

/**
 * cs_ip_matches_group - Check whether the given IP address matches members of the given IP group.
 *
 * @is_ipv6: True if @address is an IPv6 address.
 * @address: An IPv4 or IPv6 address.
 * @group:   Pointer to "struct cs_ip_group".
 *
 * Returns true if @address matches addresses in @group group, false otherwise.
 *
 * Caller holds cs_read_lock().
 */
static bool cs_ip_matches_group(const bool is_ipv6, const u8 *address,
				const struct cs_group *group)
{
	struct cs_ip_group *member;
	bool matched = false;
	const u8 size = is_ipv6 ? 16 : 4;

	list_for_each_entry_srcu(member, &group->member_list, head.list,
				 srcu_read_lock_held(&cs_ss)) {
		if (member->head.is_deleted)
			continue;
		if (member->is_ipv6 != is_ipv6)
			continue;
		if (memcmp(&member->ip[0], address, size) > 0 ||
		    memcmp(address, &member->ip[1], size) > 0)
			continue;
		matched = true;
		break;
	}
	return matched;
}

/**
 * cs_inet_entry - Check permission for INET network operation.
 *
 * @address: Pointer to "struct cs_addr_info".
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_inet_entry(const struct cs_addr_info *address)
{
	struct cs_request_info r = { };

	cs_check_auto_domain_transition();
	r.type = address->operation;
	r.param.is_ipv6 = address->inet.is_ipv6;
	r.param.ip = address->inet.address;
	r.param.i[0] = ntohs(address->inet.port);
	return cs_check_acl(&r, true);
}

/**
 * cs_check_inet_address - Check permission for inet domain socket's operation.
 *
 * @addr:     Pointer to "struct sockaddr".
 * @addr_len: Size of @addr.
 * @port:     Port number.
 * @address:  Pointer to "struct cs_addr_info".
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_check_inet_address(const struct sockaddr *addr,
				 const unsigned int addr_len, const u16 port,
				 struct cs_addr_info *address)
{
	struct cs_inet_addr_info *i = &address->inet;

	if (addr_len < sizeof(addr->sa_family))
		goto skip;
	switch (addr->sa_family) {
	case AF_INET6:
		if (addr_len < SIN6_LEN_RFC2133)
			goto skip;
		i->is_ipv6 = true;
		i->address =
			((struct sockaddr_in6 *) addr)->sin6_addr.s6_addr;
		i->port = ((struct sockaddr_in6 *) addr)->sin6_port;
		break;
	case AF_INET:
		if (addr_len < sizeof(struct sockaddr_in))
			goto skip;
		i->is_ipv6 = false;
		i->address = (u8 *) &((struct sockaddr_in *) addr)->sin_addr;
		i->port = ((struct sockaddr_in *) addr)->sin_port;
		break;
	default:
		goto skip;
	}
	if (address->operation == CS_MAC_INET_RAW_BIND ||
	    address->operation == CS_MAC_INET_RAW_SEND ||
	    address->operation == CS_MAC_INET_RAW_RECV)
		i->port = htons(port);
	return cs_inet_entry(address);
skip:
	return 0;
}

/**
 * cs_unix_entry - Check permission for UNIX network operation.
 *
 * @address: Pointer to "struct cs_addr_info".
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_unix_entry(const struct cs_addr_info *address)
{
	int error;
	char *buf = address->unix0.addr;
	int len = address->unix0.addr_len - sizeof(sa_family_t);

	if (len <= 0) {
		buf = "anonymous";
		len = 9;
	} else if (buf[0]) {
		len = strnlen(buf, len);
	}
	buf = cs_encode2(buf, len);
	if (buf) {
		struct cs_path_info addr;
		struct cs_request_info r = { };

		addr.name = buf;
		cs_fill_path_info(&addr);
		r.type = address->operation;
		r.param.s[0] = &addr;
		error = cs_check_acl(&r, true);
		kfree(buf);
	} else
		error = -ENOMEM;
	return error;
}

/**
 * cs_check_unix_address - Check permission for unix domain socket's operation.
 *
 * @addr:     Pointer to "struct sockaddr".
 * @addr_len: Size of @addr.
 * @address:  Pointer to "struct cs_addr_info".
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_check_unix_address(struct sockaddr *addr,
				 const unsigned int addr_len,
				 struct cs_addr_info *address)
{
	struct cs_unix_addr_info *u = &address->unix0;

	if (addr_len < sizeof(addr->sa_family))
		return 0;
	if (addr->sa_family != AF_UNIX)
		return 0;
	u->addr = ((struct sockaddr_un *) addr)->sun_path;
	u->addr_len = addr_len;
	return cs_unix_entry(address);
}

/**
 * cs_sock_family - Get socket's family.
 *
 * @sk: Pointer to "struct sock".
 *
 * Returns one of PF_INET, PF_INET6, PF_UNIX or 0.
 */
static u8 cs_sock_family(struct sock *sk)
{
	u8 family;

	if (cs_kernel_service())
		return 0;
	family = sk->sk_family;
	switch (family) {
	case PF_INET:
	case PF_INET6:
	case PF_UNIX:
		return family;
	default:
		return 0;
	}
}

/**
 * cs_socket_listen_permission - Check permission for listening a socket.
 *
 * @sock: Pointer to "struct socket".
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_socket_listen_permission(struct socket *sock)
{
	struct cs_addr_info address;
	const u8 family = cs_sock_family(sock->sk);
	const unsigned int type = sock->type;
	struct sockaddr_storage addr;
	int addr_len;

	if (!family || (type != SOCK_STREAM && type != SOCK_SEQPACKET))
		return 0;
#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 17, 0)
	{
		const int error = sock->ops->getname(sock, (struct sockaddr *)
						     &addr, &addr_len, 0);
		if (error)
			return error;
	}
#else
	addr_len = sock->ops->getname(sock, (struct sockaddr *) &addr, 0);
	if (addr_len < 0)
		return addr_len;
#endif
	if (family == PF_INET || family == PF_INET6)
		address.operation = CS_MAC_INET_STREAM_LISTEN;
	else if (type == SOCK_STREAM)
		address.operation = CS_MAC_UNIX_STREAM_LISTEN;
	else
		address.operation = CS_MAC_UNIX_SEQPACKET_LISTEN;
	if (family == PF_UNIX)
		return cs_check_unix_address((struct sockaddr *) &addr,
					     addr_len, &address);
	return cs_check_inet_address((struct sockaddr *) &addr, addr_len, 0,
				     &address);
}

/**
 * cs_socket_connect_permission - Check permission for setting the remote address of a socket.
 *
 * @sock:     Pointer to "struct socket".
 * @addr:     Pointer to "struct sockaddr".
 * @addr_len: Size of @addr.
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_socket_connect_permission(struct socket *sock,
					struct sockaddr *addr, int addr_len)
{
	struct cs_addr_info address;
	const u8 family = cs_sock_family(sock->sk);

	if (!family)
		return 0;
	switch (sock->type) {
	case SOCK_DGRAM:
		address.operation = family == PF_UNIX ?
			CS_MAC_UNIX_DGRAM_SEND :
		CS_MAC_INET_DGRAM_SEND;
		break;
	case SOCK_RAW:
		address.operation = CS_MAC_INET_RAW_SEND;
		break;
	case SOCK_STREAM:
		address.operation = family == PF_UNIX ?
			CS_MAC_UNIX_STREAM_CONNECT :
		CS_MAC_INET_STREAM_CONNECT;
		break;
	case SOCK_SEQPACKET:
		address.operation = CS_MAC_UNIX_SEQPACKET_CONNECT;
		break;
	default:
		return 0;
	}
	if (family == PF_UNIX)
		return cs_check_unix_address(addr, addr_len, &address);
	return cs_check_inet_address(addr, addr_len, sock->sk->sk_protocol,
				     &address);
}

/**
 * cs_socket_bind_permission - Check permission for setting the local address of a socket.
 *
 * @sock:     Pointer to "struct socket".
 * @addr:     Pointer to "struct sockaddr".
 * @addr_len: Size of @addr.
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_socket_bind_permission(struct socket *sock,
				     struct sockaddr *addr, int addr_len)
{
	struct cs_addr_info address;
	const u8 family = cs_sock_family(sock->sk);
	const unsigned int type = sock->type;

	if (!family)
		return 0;
	switch (type) {
	case SOCK_STREAM:
		address.operation = family == PF_UNIX ?
			CS_MAC_UNIX_STREAM_BIND :
		CS_MAC_INET_STREAM_BIND;
		break;
	case SOCK_DGRAM:
		address.operation = family == PF_UNIX ?
			CS_MAC_UNIX_DGRAM_BIND :
		CS_MAC_INET_DGRAM_BIND;
		break;
	case SOCK_RAW:
		address.operation = CS_MAC_INET_RAW_BIND;
		break;
	case SOCK_SEQPACKET:
		address.operation = CS_MAC_UNIX_SEQPACKET_BIND;
		break;
	default:
		return 0;
	}
	if (family == PF_UNIX)
		return cs_check_unix_address(addr, addr_len, &address);
	return cs_check_inet_address(addr, addr_len, sock->sk->sk_protocol,
				     &address);
}

/**
 * cs_socket_sendmsg_permission - Check permission for sending a datagram.
 *
 * @sock: Pointer to "struct socket".
 * @msg:  Pointer to "struct msghdr".
 * @size: Unused.
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_socket_sendmsg_permission(struct socket *sock,
					struct msghdr *msg, int size)
{
	struct cs_addr_info address;
	const u8 family = cs_sock_family(sock->sk);
	const unsigned int type = sock->type;

	if (!msg->msg_name || !family ||
	    (type != SOCK_DGRAM && type != SOCK_RAW))
		return 0;
	if (family == PF_UNIX)
		address.operation = CS_MAC_UNIX_DGRAM_SEND;
	else if (type == SOCK_DGRAM)
		address.operation = CS_MAC_INET_DGRAM_SEND;
	else
		address.operation = CS_MAC_INET_RAW_SEND;
	if (family == PF_UNIX)
		return cs_check_unix_address((struct sockaddr *)
					     msg->msg_name, msg->msg_namelen,
					     &address);
	return cs_check_inet_address((struct sockaddr *) msg->msg_name,
				     msg->msg_namelen, sock->sk->sk_protocol,
				     &address);
}

/**
 * cs_socket_post_accept_permission - Check permission for accepting a socket.
 *
 * @sock:    Pointer to "struct socket".
 * @newsock: Pointer to "struct socket".
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_socket_post_accept_permission(struct socket *sock,
					    struct socket *newsock)
{
	struct cs_addr_info address;
	const u8 family = cs_sock_family(sock->sk);
	const unsigned int type = sock->type;
	struct sockaddr_storage addr;
	int addr_len;

	if (!family || (type != SOCK_STREAM && type != SOCK_SEQPACKET))
		return 0;
#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 17, 0)
	{
		const int error = newsock->ops->getname(newsock,
							(struct sockaddr *)
							&addr, &addr_len, 2);
		if (error)
			return error;
	}
#else
	addr_len = newsock->ops->getname(newsock, (struct sockaddr *) &addr,
					 2);
	if (addr_len < 0)
		return addr_len;
#endif
	if (family == PF_INET || family == PF_INET6)
		address.operation = CS_MAC_INET_STREAM_ACCEPT;
	else if (type == SOCK_STREAM)
		address.operation = CS_MAC_UNIX_STREAM_ACCEPT;
	else
		address.operation = CS_MAC_UNIX_SEQPACKET_ACCEPT;
	if (family == PF_UNIX)
		return cs_check_unix_address((struct sockaddr *) &addr,
					     addr_len, &address);
	return cs_check_inet_address((struct sockaddr *) &addr, addr_len, 0,
				     &address);
}

#ifdef CONFIG_CAITSITH_NETWORK_RECVMSG

/**
 * cs_socket_post_recvmsg_permission - Check permission for receiving a datagram.
 *
 * @sk:    Pointer to "struct sock".
 * @skb:   Pointer to "struct sk_buff".
 * @flags: Flags passed to skb_recv_datagram().
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_socket_post_recvmsg_permission(struct sock *sk,
					     struct sk_buff *skb, int flags)
{
	struct cs_addr_info address;
	const u8 family = cs_sock_family(sk);
	const unsigned int type = sk->sk_type;
	struct sockaddr_storage addr;

	if (!family || (type != SOCK_DGRAM && type != SOCK_RAW))
		return 0;
	if (family == PF_UNIX)
		address.operation = CS_MAC_UNIX_DGRAM_RECV;
	else if (type == SOCK_DGRAM)
		address.operation = CS_MAC_INET_DGRAM_RECV;
	else
		address.operation = CS_MAC_INET_RAW_RECV;
	switch (family) {
	case PF_INET6:
		{
			struct in6_addr *sin6 = (struct in6_addr *) &addr;

			address.inet.is_ipv6 = true;
			if (type == SOCK_DGRAM &&
			    skb->protocol == htons(ETH_P_IP))
				ipv6_addr_set(sin6, 0, 0, htonl(0xffff),
					      ip_hdr(skb)->saddr);
			else
				*sin6 = ipv6_hdr(skb)->saddr;
			break;
		}
	case PF_INET:
		{
			struct in_addr *sin4 = (struct in_addr *) &addr;

			address.inet.is_ipv6 = false;
			sin4->s_addr = ip_hdr(skb)->saddr;
			break;
		}
	default: /* == PF_UNIX */
		{
			struct unix_address *u = unix_sk(skb->sk)->addr;
			unsigned int addr_len;

			if (u && u->len <= sizeof(addr)) {
				addr_len = u->len;
				memcpy(&addr, u->name, addr_len);
			} else {
				addr_len = sizeof(addr.ss_family);
				addr.ss_family = AF_UNIX;
			}
			if (cs_check_unix_address((struct sockaddr *) &addr,
						  addr_len, &address))
				goto out;
			return 0;
		}
	}
	address.inet.address = (u8 *) &addr;
	if (type == SOCK_DGRAM)
		address.inet.port = udp_hdr(skb)->source;
	else
		address.inet.port = htons(sk->sk_protocol);
	if (cs_inet_entry(&address))
		goto out;
	return 0;
out:
	/*
	 * Remove from queue if MSG_PEEK is used so that
	 * the head message from unwanted source in receive queue will not
	 * prevent the caller from picking up next message from wanted source
	 * when the caller is using MSG_PEEK flag for picking up.
	 */
	{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(2, 6, 35)
		bool slow = false;

		if (type == SOCK_DGRAM && family != PF_UNIX)
			slow = lock_sock_fast(sk);
#else
		if (type == SOCK_DGRAM && family != PF_UNIX)
			lock_sock(sk);
#endif
		skb_kill_datagram(sk, skb, flags);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(2, 6, 35)
		if (type == SOCK_DGRAM && family != PF_UNIX)
			unlock_sock_fast(sk, slow);
#else
		if (type == SOCK_DGRAM && family != PF_UNIX)
			release_sock(sk);
#endif
	}
	return -EPERM;
}

#endif

#endif

#if defined(CONFIG_CAITSITH_CAPABILITY) || defined(CONFIG_CAITSITH_NETWORK)

/**
 * cs_kernel_service - Check whether I'm kernel service or not.
 *
 * Returns true if I'm kernel service, false otherwise.
 */
static bool cs_kernel_service(void)
{
	/* Nothing to do if I am a kernel service. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 5, 0) && LINUX_VERSION_CODE < KERNEL_VERSION(5, 12, 0)
	return (current->flags & (PF_KTHREAD | PF_IO_WORKER)) == PF_KTHREAD;
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(2, 6, 27)
	return current->flags & PF_KTHREAD;
#else
	return segment_eq(get_fs(), KERNEL_DS);
#endif
}

#endif

#ifdef CONFIG_CAITSITH_CAPABILITY

// TODO we could special-case some caps and add additional info, e.g for use_kernel_module
/**
 * cs_capable - Check permission for capability.
 *
 * @operation: Type of operation.
 *
 * Returns true on success, false otherwise.
 */
static bool cs_capable(const u8 operation)
{
	struct cs_request_info r = { };

	r.type = cs_c2mac[operation];
	return !cs_check_acl(&r, true);
}

/**
 * cs_socket_create_permission - Check permission for creating a socket.
 *
 * @family:   Protocol family.
 * @type:     Unused.
 * @protocol: Unused.
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_socket_create_permission(int family, int type, int protocol)
{
	if (cs_kernel_service())
		return 0;
	if (family == PF_PACKET && !cs_capable(CCS_USE_PACKET_SOCKET))
		return -EPERM;
	if (family == PF_NETLINK && !cs_capable(CCS_USE_ROUTE_SOCKET))
		return -EPERM;
	return 0;
}

#endif

/**
 * cs_manager - Check whether the current process is a policy manager.
 *
 * Returns true if the current process is permitted to modify policy
 * via /sys/kernel/security/caitsith/ interface.
 *
 * Caller holds cs_read_lock().
 */
bool cs_manager(void)
{
	struct cs_security *task;

	if (!cs_policy_loaded)
		return true;
	task = cs_current_security();
	if (task->cs_flags & CS_TASK_IS_MANAGER)
		return true;
	{
		struct cs_request_info r = { };

		r.type = CS_MAC_MODIFY_POLICY;
		if (cs_check_acl(&r, true) == 0) {
			/* Set manager flag. */
			task->cs_flags |= CS_TASK_IS_MANAGER;
			return true;
		}
	}
	{ /* Reduce error messages. */
		static pid_t cs_last_pid;
		const pid_t pid = current->pid;

		if (cs_last_pid != pid) {
			const char *exe = cs_get_exe();

			printk(KERN_WARNING "'%s' (pid=%u domain='%s') is not permitted to update policies.\n",
			       exe,
			       pid, task->cs_domain_info->domainname->name);
			cs_last_pid = pid;
			kfree(exe);
		}
	}
	return false;
}

#ifdef CONFIG_CAITSITH_PTRACE

/**
 * cs_ptrace_permission - Check permission for ptrace().
 *
 * @request: Command number.
 * @pid:     Target's PID.
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_ptrace_permission(long request, long pid)
{
	struct cs_domain_info *dest;
	int error = -ESRCH;
	const int idx = cs_read_lock();

	cs_check_auto_domain_transition();
	if (request == PTRACE_TRACEME) {
		dest = cs_current_domain();
	} else {
		struct task_struct *p;

		cs_tasklist_lock();
		p = caitsith_exports.find_task_by_vpid((pid_t) pid);
		if (p)
			dest = cs_task_domain(p);
		else
			dest = NULL;
		cs_tasklist_unlock();
	}
	if (dest) {
		struct cs_request_info r = { };

		r.type = CS_MAC_PTRACE;
		r.param.i[0] = request;
		r.param.s[0] = dest->domainname;
		error = cs_check_acl(&r, true);
	}
	cs_read_unlock(idx);
	return error;
}

#endif

#ifdef CONFIG_CAITSITH_SIGNAL

/**
 * cs_signal_permission - Check permission for signal.
 *
 * @sig: Signal number.
 *
 * Returns 0 on success, negative value otherwise.
 *
 * Caller holds cs_read_lock().
 */
static int cs_signal_permission(const int sig)
{
	struct cs_request_info r = { };
	const int idx = cs_read_lock();
	int error;

	cs_check_auto_domain_transition();
	r.type = CS_MAC_SIGNAL;
	r.param.i[0] = sig;
	error = cs_check_acl(&r, true);
	cs_read_unlock(idx);
	return error;
}

/**
 * cs_signal_permission0 - Check permission for signal.
 *
 * @pid: Unused.
 * @sig: Signal number.
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_signal_permission0(const int pid, const int sig)
{
	return cs_signal_permission(sig);
}

/**
 * cs_signal_permission1 - Permission check for signal().
 *
 * @tgid: Unused.
 * @pid:  Unused.
 * @sig:  Signal number.
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_signal_permission1(pid_t tgid, pid_t pid, int sig)
{
	return cs_signal_permission(sig);
}

#endif

#ifdef CONFIG_CAITSITH_ENVIRON

/**
 * cs_env_perm - Check permission for environment variable's name.
 *
 * @r:     Pointer to "struct cs_request_info".
 * @name:  Name of environment variable. Maybe "".
 * @value: Value of environment variable. Maybe "".
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_env_perm(struct cs_request_info *r, const char *name,
		       const char *value)
{
	struct cs_path_info n;
	struct cs_path_info v;

	n.name = name;
	cs_fill_path_info(&n);
	v.name = value;
	cs_fill_path_info(&v);
	r->type = CS_MAC_ENVIRON;
	r->param.s[2] = &n;
	r->param.s[3] = &v;
	return cs_check_acl(r, false);
}

/**
 * cs_environ - Check permission for environment variable names.
 *
 * @r: Pointer to "struct cs_request_info".
 *
 * Returns 0 on success, negative value otherwise.
 */
static int cs_environ(struct cs_request_info *r)
{
	struct linux_binprm *bprm = r->bprm;
	/* env_page.data is allocated by cs_dump_page(). */
	struct cs_page_dump env_page = { };
	char *arg_ptr; /* Size is CS_EXEC_TMPSIZE bytes */
	int arg_len = 0;
	unsigned long pos = bprm->p;
	int offset = pos % PAGE_SIZE;
	int argv_count = bprm->argc;
	int envp_count = bprm->envc;
	int error = -ENOMEM;

	arg_ptr = kzalloc(CS_EXEC_TMPSIZE, GFP_NOFS);
	if (!arg_ptr) {
		r->failed_by_oom = true;
		goto out;
	}
	while (error == -ENOMEM) {
		if (!cs_dump_page(bprm, pos, &env_page)) {
			r->failed_by_oom = true;
			goto out;
		}
		pos += PAGE_SIZE - offset;
		/* Read. */
		while (argv_count && offset < PAGE_SIZE) {
			if (!env_page.data[offset++])
				argv_count--;
		}
		if (argv_count) {
			offset = 0;
			continue;
		}
		while (offset < PAGE_SIZE) {
			char *value;
			const unsigned char c = env_page.data[offset++];

			if (c && arg_len < CS_EXEC_TMPSIZE - 10) {
				if (c > ' ' && c < 127 && c != '\\') {
					arg_ptr[arg_len++] = c;
				} else {
					arg_ptr[arg_len++] = '\\';
					arg_ptr[arg_len++] = (c >> 6) + '0';
					arg_ptr[arg_len++]
						= ((c >> 3) & 7) + '0';
					arg_ptr[arg_len++] = (c & 7) + '0';
				}
			} else {
				arg_ptr[arg_len] = '\0';
			}
			if (c)
				continue;
			value = strchr(arg_ptr, '=');
			if (value)
				*value++ = '\0';
			else
				value = "";
			if (cs_env_perm(r, arg_ptr, value)) {
				error = -EPERM;
				break;
			}
			if (!--envp_count) {
				error = 0;
				break;
			}
			arg_len = 0;
		}
		offset = 0;
	}
out:
	kfree(env_page.data);
	kfree(arg_ptr);
	return error;
}

#endif

/**
 * cs_path_matches_group_or_pattern - Check whether the given pathname matches the given group or the given pattern.
 *
 * @path:    Pointer to "struct cs_path_info".
 * @group:   Pointer to "struct cs_group". Maybe NULL.
 * @pattern: Pointer to "struct cs_path_info". Maybe NULL.
 * @match:   True if positive match, false otherwise.
 *
 * Returns true on success, false otherwise.
 */
static bool cs_path_matches_group_or_pattern
(const struct cs_path_info *path, const struct cs_group *group,
 const struct cs_path_info *pattern, const bool match)
{
	if (group)
		return cs_path_matches_group(path, group) == match;
	else if (pattern != &cs_null_name)
		return cs_path_matches_pattern(path, pattern) == match;
	else
		return !match;
}

/**
 * cs_check_argv - Check argv[] in "struct linux_binbrm".
 *
 * @r:     Pointer to "struct cs_request_info".
 * @index: Index number to check.
 * @group: Pointer to "struct cs_group". Maybe NULL.
 * @value: Pointer to "struct cs_path_info". NULL if @group != NULL.
 * @match: True if positive match, false otherwise.
 *
 * Returns true on success, false otherwise.
 */
static bool cs_check_argv(struct cs_request_info *r, unsigned long index,
			  const struct cs_group *group,
			  const struct cs_path_info *value,
			  const bool match)
{
	struct linux_binprm *bprm = r->bprm;
	struct cs_page_dump *dump = &r->dump;
	char *arg_ptr = r->tmp;
	int arg_len = 0;
	unsigned long pos = bprm->p;
	int offset = pos % PAGE_SIZE;
	struct cs_path_info arg;

	if (index > bprm->argc)
		return false;
	while (1) {
		if (!cs_dump_page(bprm, pos, dump)) {
			r->failed_by_oom = true;
			return false;
		}
		pos += PAGE_SIZE - offset;
		while (offset < PAGE_SIZE) {
			const unsigned char c = dump->data[offset++];

			if (index) {
				if (!c)
					index--;
				continue;
			}
			if (c && arg_len < CS_EXEC_TMPSIZE - 10) {
				if (c > ' ' && c < 127 && c != '\\') {
					arg_ptr[arg_len++] = c;
				} else {
					arg_ptr[arg_len++] = '\\';
					arg_ptr[arg_len++] = (c >> 6) + '0';
					arg_ptr[arg_len++] =
						((c >> 3) & 7) + '0';
					arg_ptr[arg_len++] = (c & 7) + '0';
				}
				continue;
			}
			arg_ptr[arg_len] = '\0';
			arg.name = arg_ptr;
			cs_fill_path_info(&arg);
			return cs_path_matches_group_or_pattern
				(&arg, group, value, match);
		}
		offset = 0;
	}
}

/**
 * cs_check_envp - Check envp[] in "struct linux_binbrm".
 *
 * @r:     Pointer to "struct cs_request_info".
 * @name:  Pointer to "struct cs_path_info".
 * @group: Pointer to "struct cs_group". Maybe NULL.
 * @value: Pointer to "struct cs_path_info". NULL if @group != NULL.
 * @match: True if positive match, false otherwise.
 *
 * Returns true on success, false otherwise.
 */
static bool cs_check_envp(struct cs_request_info *r,
			  const struct cs_path_info *name,
			  const struct cs_group *group,
			  const struct cs_path_info *value,
			  const bool match)
{
	struct linux_binprm *bprm = r->bprm;
	struct cs_page_dump *dump = &r->dump;
	char *arg_ptr = r->tmp;
	int arg_len = 0;
	unsigned long pos = bprm->p;
	int offset = pos % PAGE_SIZE;
	int argv_count = bprm->argc;
	int envp_count = bprm->envc;
	bool result = false;
	struct cs_path_info env;
	char *cp;

	while (envp_count) {
		if (!cs_dump_page(bprm, pos, dump)) {
			r->failed_by_oom = true;
			return false;
		}
		pos += PAGE_SIZE - offset;
		while (envp_count && offset < PAGE_SIZE) {
			const unsigned char c = dump->data[offset++];

			if (argv_count) {
				if (!c)
					argv_count--;
				continue;
			}
			if (c && arg_len < CS_EXEC_TMPSIZE - 10) {
				if (c > ' ' && c < 127 && c != '\\') {
					arg_ptr[arg_len++] = c;
				} else {
					arg_ptr[arg_len++] = '\\';
					arg_ptr[arg_len++] = (c >> 6) + '0';
					arg_ptr[arg_len++] =
						((c >> 3) & 7) + '0';
					arg_ptr[arg_len++] = (c & 7) + '0';
				}
			} else {
				arg_ptr[arg_len] = '\0';
			}
			if (c)
				continue;
			arg_len = 0;
			envp_count--;
			/* Check. */
			cp = strchr(arg_ptr, '=');
			if (!cp)
				cp = "";
			else
				*cp++ = '\0';
			env.name = arg_ptr;
			cs_fill_path_info(&env);
			if (!cs_path_matches_pattern(&env, name))
				continue;
			result = true;
			env.name = cp;
			cs_fill_path_info(&env);
			if (cs_path_matches_group_or_pattern
			    (&env, group, value, match))
				continue;
			return false;
		}
		offset = 0;
	}
	/*
	 * Return value rule:
	 *
	 * Condition envp["ENV"]=NULL
	 * +----------------------+-------------+------------+-------------+
	 * | environment variable | bool result | bool match | return      |
	 * +----------------------+-------------+------------+-------------+
	 * | undefined            | false       | true       | true        |
	 * | defined but unmatch  | true        | true       | unreachable |
	 * | defined and match    | true        | true       | unreachable |
	 * +----------------------+-------------+------------+-------------+
	 *
	 * Condition envp["ENV"]!=NULL
	 * +----------------------+-------------+------------+-------------+
	 * | environment variable | bool result | bool match | return      |
	 * +----------------------+-------------+------------+-------------+
	 * | undefined            | false       | false      | false       |
	 * | defined but unmatch  | true        | false      | true        |
	 * | defined and match    | true        | false      | true        |
	 * +----------------------+-------------+------------+-------------+
	 *
	 * Condition envp["ENV"]="VALUE" or envp["ENV"]=@GROUP
	 * +----------------------+-------------+------------+-------------+
	 * | environment variable | bool result | bool match | return      |
	 * +----------------------+-------------+------------+-------------+
	 * | undefined            | false       | true       | false       |
	 * | defined but unmatch  | true        | true       | unreachable |
	 * | defined and match    | true        | true       | true        |
	 * +----------------------+-------------+------------+-------------+
	 *
	 * Condition envp["ENV"]!="VALUE" or envp["ENV"]!=@GROUP
	 * +----------------------+-------------+------------+-------------+
	 * | environment variable | bool result | bool match | return      |
	 * +----------------------+-------------+------------+-------------+
	 * | undefined            | false       | false      | true        |
	 * | defined but unmatch  | true        | false      | true        |
	 * | defined and match    | true        | false      | unreachable |
	 * +----------------------+-------------+------------+-------------+
	 *
	 * FIXME: What should I do if multiple values with the same environment
	 * variable name (e.g. HOME=/ and HOME=/root ) are passed in a way
	 * comparison results differ?
	 */
	return value == &cs_null_name ? result != match : result || !match;
}

/**
 * cs_get_attributes - Revalidate "struct inode".
 *
 * @r: Pointer to "struct cs_request_info".
 *
 * Returns nothing.
 */
void cs_get_attributes(struct cs_request_info *r)
{
	u8 i;
	struct dentry *dentry = NULL;

	if (r->obj.validate_done)
		return;
	for (i = 0; i < CS_MAX_PATH_STAT; i++) {
		struct inode *inode;

		switch (i) {
		case CS_PATH1:
			dentry = r->obj.path[0].dentry;
			if (!dentry)
				continue;
			break;
		case CS_PATH2:
			dentry = r->obj.path[1].dentry;
			if (!dentry)
				continue;
			break;
		default:
			if (!dentry)
				continue;
			dentry = dget_parent(dentry);
			break;
		}
		inode = d_backing_inode(dentry);
		if (inode) {
			struct cs_mini_stat *stat = &r->obj.stat[i];

			stat->uid  = inode->i_uid;
			stat->gid  = inode->i_gid;
			stat->ino  = inode->i_ino;
			stat->mode = inode->i_mode;
			stat->dev  = inode->i_sb->s_dev;
			stat->rdev = inode->i_rdev;
			stat->fsmagic = dentry->d_sb->s_magic;
			r->obj.stat_valid[i] = true;
		}
		if (i & 1) /* parent directory */
			dput(dentry);
	}
	r->obj.validate_done = true;
}

// TODO refactor
static bool cs_check_path_xattr(struct cs_request_info *r, const u8 slot,
			  const struct cs_path_info *name,
			  const struct cs_group *group,
			  const struct cs_path_info *value,
			  const bool match) 
{
	bool found = false;
	bool fail = false;
	
	/* Check out-of-range slot, as in cs_cond2arg */
	if (slot >= CS_MAX_PATH_STAT)
		return false;
	
	const struct path *path = &r->obj.path[slot >> 1];

	struct dentry *dentry = path->dentry;
	if (!dentry)
		goto out;
	if (slot & 1)
		dentry = dget_parent(dentry);

	struct inode *inode = d_backing_inode(dentry);
	if (!inode)
		goto dput;

	/* 
		Try medium-sized pre-allocated buffer and allocate required size 
		if value wont fit, so we're doing 1 syscall instead of 2 in most cases.
		kzalloc is used for medium buffer and kvzalloc is used when we need larger 
	*/
	char *buf = kzalloc(CS_PATH_XATTR_VALUE_PREALLOC_SIZE + 1, GFP_NOFS);
	if (!buf)
		goto oom;

	ssize_t len = __vfs_getxattr(dentry, inode, name->name, buf, CS_PATH_XATTR_VALUE_PREALLOC_SIZE);
	if (unlikely(len == -ERANGE))
	{
		const ssize_t size = __vfs_getxattr(dentry, inode, name->name, NULL, 0);
		if (size < 0)
			goto free;
		// safe: buf is kzalloc'd at this point
		kfree(buf);

		// SSIZE_MAX is always larger then XATTR_SIZE_MAX (checked by FS handler) 
		buf = kvzalloc(size + 1, GFP_NOFS);
		if (!buf)
			goto oom;

		len = __vfs_getxattr(dentry, inode, name->name, buf, size);
	}
	if (len<0)
		goto free;
	buf[len] = '\0';

	found = true;

	struct cs_path_info xval;
	xval.name = buf;
	cs_fill_path_info(&xval);
	if (!cs_path_matches_group_or_pattern(&xval, group, value, match))
		fail = true;	

free:
	/* kvfree() is fine for both kvzalloc() and kzalloc() */
	kvfree(buf);
dput:
	if (slot & 1) dput(dentry);
out:
	if (fail) return false;

	// (almost, we always fail on oom) mirrors cs_check_envp()'s truth table
	return value == &cs_null_name ? found != match : found || !match;
oom:
	r->failed_by_oom = true;
	fail = true;
	goto dput; 
	
}


/**
 * cs_populate_patharg - Calculate pathname for permission check and audit logs.
 *
 * @r:     Pointer to "struct cs_request_info".
 * @first: True for first pathname, false for second pathname.
 *
 * Returns nothing.
 */
void cs_populate_patharg(struct cs_request_info *r, const bool first)
{
	struct cs_path_info *buf = &r->obj.pathname[!first];
	struct path *path = &r->obj.path[!first];

	if (!buf->name && path->dentry) {
		buf->name = cs_realpath(path);
		/* Set OOM flag if failed. */
		if (!buf->name) {
			r->failed_by_oom = true;
			return;
		}
		cs_fill_path_info(buf);
	}
	if (!r->param.s[!first] && buf->name)
		r->param.s[!first] = buf;
}

/**
 * cs_cond2arg - Assign values to condition variables.
 *
 * @arg:   Pointer to "struct cs_cond_arg".
 * @cmd:   One of values in "enum cs_conditions_index".
 * @condp: Pointer to "union cs_condition_element *".
 * @r:     Pointer to "struct cs_request_info".
 *
 * Returns true on success, false otherwise.
 *
 * This function should not fail. But it can fail if (for example) out of
 * memory has occurred while calculating cs_populate_patharg() or
 * cs_get_exename().
 */
static bool cs_cond2arg(struct cs_cond_arg *arg,
			const enum cs_conditions_index cmd,
			const union cs_condition_element **condp,
			struct cs_request_info *r)
{
	struct cs_mini_stat *stat;
	u64 value;
	const struct linux_binprm *bprm = r->bprm;
	const struct cs_request_param *param = &r->param;

	arg->type = CS_ARG_TYPE_NUMBER;
	switch (cmd) {
	case CS_SELF_UID:
		value = from_kuid(&init_user_ns, current_uid());
		break;
	case CS_SELF_EUID:
		value = from_kuid(&init_user_ns, current_euid());
		break;
	case CS_SELF_SUID:
		value = from_kuid(&init_user_ns, current_suid());
		break;
	case CS_SELF_FSUID:
		value = from_kuid(&init_user_ns, current_fsuid());
		break;
	case CS_SELF_GID:
		value = from_kgid(&init_user_ns, current_gid());
		break;
	case CS_SELF_EGID:
		value = from_kgid(&init_user_ns, current_egid());
		break;
	case CS_SELF_SGID:
		value = from_kgid(&init_user_ns, current_sgid());
		break;
	case CS_SELF_FSGID:
		value = from_kgid(&init_user_ns, current_fsgid());
		break;
	case CS_SELF_PID:
		value = cs_sys_getpid();
		break;
	case CS_SELF_PPID:
		value = cs_sys_getppid();
		break;
	case CS_MEMTARG_STACK:
		value = CS_MEMORY_STACK;
		break;
	case CS_MEMTARG_HEAP:
		value = CS_MEMORY_HEAP;
		break;
	case CS_MEMTARG_OTHER:
		value = CS_MEMORY_OTHER;
		break;
	case CS_MEMTARG_OTHER_COW:
		value = CS_MEMORY_OTHER_COW;
		break;
	case CS_OBJ_IS_SOCKET:
		value = S_IFSOCK;
		break;
	case CS_OBJ_IS_SYMLINK:
		value = S_IFLNK;
		break;
	case CS_OBJ_IS_FILE:
		value = S_IFREG;
		break;
	case CS_OBJ_IS_BLOCK_DEV:
		value = S_IFBLK;
		break;
	case CS_OBJ_IS_DIRECTORY:
		value = S_IFDIR;
		break;
	case CS_OBJ_IS_CHAR_DEV:
		value = S_IFCHR;
		break;
	case CS_OBJ_IS_FIFO:
		value = S_IFIFO;
		break;
	case CS_EXEC_ARGC:
		if (!bprm)
			return false;
		value = bprm->argc;
		break;
	case CS_EXEC_ENVC:
		if (!bprm)
			return false;
		value = bprm->envc;
		break;
	case CS_TASK_TYPE:
		value = ((u8) cs_current_flags()) &
			CS_TASK_IS_EXECUTE_HANDLER;
		break;
	case CS_TASK_EXECUTE_HANDLER:
		value = CS_TASK_IS_EXECUTE_HANDLER;
		break;
	case CS_ARGV_ENTRY:
	case CS_IMM_NUMBER_ENTRY1:
		value = (*condp)->value;
		(*condp)++;
		break;
	case CS_IMM_KEY_ENTRY: 
	{
		const u8 right_key_cmd = (*condp)->value;
		(*condp)++;
		return cs_cond2arg(arg, right_key_cmd, condp, r);
	}
	case CS_COND_NARG0:
		value = param->i[0];
		break;
	case CS_COND_NARG1:
		value = param->i[1];
		break;
	case CS_COND_NARG2:
		value = param->i[2];
		break;
	case CS_HANDLER_PATH:
	case CS_TRANSIT_DOMAIN:
	case CS_TRANSIT_DOMAIN_ATTR:
	case CS_SELF_DOMAIN_ATTR:
	case CS_COND_IPARG:
		/* Values are loaded by caller. Just return a dummy. */
		arg->type = CS_ARG_TYPE_NONE;
		value = 0;
		break;
	default:
		goto not_single_value;
	}
	arg->value[0] = value;
	arg->value[1] = value;
	return true;
not_single_value:
	if (cmd == CS_IMM_NUMBER_ENTRY2) {
		arg->value[0] = (*condp)->value;
		(*condp)++;
		arg->value[1] = (*condp)->value;
		(*condp)++;
		return true;
	}

	switch (cmd) {
	case CS_COND_SARG0:
		if (!r->param.s[0])
			cs_populate_patharg(r, true);
		arg->name = r->param.s[0];
		break;
	case CS_COND_SARG1:
		if (!r->param.s[1])
			cs_populate_patharg(r, false);
		arg->name = r->param.s[1];
		break;
	case CS_COND_SARG2:
		arg->name = r->param.s[2];
		break;
	case CS_COND_SARG3:
		arg->name = r->param.s[3];
		break;
	case CS_ENVP_ENTRY:
	case CS_IMM_NAME_ENTRY:
	 CS_PATH_XATTR_ENTRIES:
		arg->name = (*condp)->path;
		(*condp)++;
		break;
	case CS_SELF_EXE:
		if (!r->exename.name) {
			cs_get_exename(&r->exename);
			/* Set OOM flag if failed. */
			if (!r->exename.name)
				r->failed_by_oom = true;
		}
		arg->name = &r->exename;
		break;
	case CS_COND_DOMAIN:
		arg->name = r->param.s[0];
		break;
	case CS_SELF_DOMAIN:
		arg->name = cs_current_domain()->domainname;
		break;
	default:
		goto not_single_name;
	}
	
	if (!arg->name)
		return false;
	arg->type = CS_ARG_TYPE_NAME;
	return true;
not_single_name:
	if (cmd == CS_IMM_GROUP) {
		arg->type = CS_ARG_TYPE_GROUP;
		arg->group = (*condp)->group;
		(*condp)++;
		return true;
	}
#ifdef CONFIG_CAITSITH_NETWORK
	if (cmd == CS_IMM_IPV4ADDR_ENTRY1) {
		arg->type = CS_ARG_TYPE_IPV4ADDR;
		memmove(&arg->ip[0], &(*condp)->ip, 4);
		memmove(&arg->ip[1], &(*condp)->ip, 4);
		(*condp)++;
		return true;
	}
	if (cmd == CS_IMM_IPV4ADDR_ENTRY2) {
		arg->type = CS_ARG_TYPE_IPV4ADDR;
		memmove(&arg->ip[0], &(*condp)->ip, 4);
		(*condp)++;
		memmove(&arg->ip[1], &(*condp)->ip, 4);
		(*condp)++;
		return true;
	}
	if (cmd == CS_IMM_IPV6ADDR_ENTRY1) {
		arg->type = CS_ARG_TYPE_IPV6ADDR;
		memmove(&arg->ip[0], &(*condp)->ip, 16);
		memmove(&arg->ip[1], &(*condp)->ip, 16);
		*condp = (void *)
			(((u8 *) *condp) + sizeof(struct in6_addr));
		return true;
	}
	if (cmd == CS_IMM_IPV6ADDR_ENTRY2) {
		arg->type = CS_ARG_TYPE_IPV6ADDR;
		memmove(&arg->ip[0], &(*condp)->ip, 16);
		*condp = (void *)
			(((u8 *) *condp) + sizeof(struct in6_addr));
		memmove(&arg->ip[1], &(*condp)->ip, 16);
		*condp = (void *)
			(((u8 *) *condp) + sizeof(struct in6_addr));
		return true;
	}
#endif
	switch (cmd) {
	case CS_MODE_SETUID:
		value = S_ISUID;
		break;
	case CS_MODE_SETGID:
		value = S_ISGID;
		break;
	case CS_MODE_STICKY:
		value = S_ISVTX;
		break;
	case CS_MODE_OWNER_READ:
		value = S_IRUSR;
		break;
	case CS_MODE_OWNER_WRITE:
		value = S_IWUSR;
		break;
	case CS_MODE_OWNER_EXECUTE:
		value = S_IXUSR;
		break;
	case CS_MODE_GROUP_READ:
		value = S_IRGRP;
		break;
	case CS_MODE_GROUP_WRITE:
		value = S_IWGRP;
		break;
	case CS_MODE_GROUP_EXECUTE:
		value = S_IXGRP;
		break;
	case CS_MODE_OTHERS_READ:
		value = S_IROTH;
		break;
	case CS_MODE_OTHERS_WRITE:
		value = S_IWOTH;
		break;
	case CS_MODE_OTHERS_EXECUTE:
		value = S_IXOTH;
		break;
	case CS_MEMPROT_READ:
		value = PROT_READ;
		break;
	case CS_MEMPROT_WRITE:
		value = PROT_WRITE;
		break;
	case CS_MEMPROT_EXEC:
		value = PROT_EXEC;
		break;
	default:
		goto not_bitop;
	}
	arg->type = CS_ARG_TYPE_BITOP;
	arg->value[0] = value;
	return true;
not_bitop:
	const unsigned int cmd_path_attribute = cmd - CS_PATH_ATTRIBUTE_START;

	arg->type = CS_ARG_TYPE_NUMBER;
	if (!r->obj.path[0].dentry && !r->obj.path[1].dentry)
		return false;
	cs_get_attributes(r);
	
	value = cmd_path_attribute >> 4;
	if (value >= CS_MAX_PATH_STAT) /* Guard against out-of-bounds slot XXX correct ? */
		return false;
	stat = &r->obj.stat[value];

	switch (cmd_path_attribute & 0xF) {
	case CS_PATH_ATTRIBUTE_UID:
		value = from_kuid(&init_user_ns, stat->uid);
		break;
	case CS_PATH_ATTRIBUTE_GID:
		value = from_kgid(&init_user_ns, stat->gid);
		break;
	case CS_PATH_ATTRIBUTE_INO:
		value = stat->ino;
		break;
	case CS_PATH_ATTRIBUTE_MAJOR:
		value = MAJOR(stat->dev);
		break;
	case CS_PATH_ATTRIBUTE_MINOR:
		value = MINOR(stat->dev);
		break;
	case CS_PATH_ATTRIBUTE_TYPE:
		value = stat->mode & S_IFMT;
		break;
	case CS_PATH_ATTRIBUTE_DEV_MAJOR:
		value = MAJOR(stat->rdev);
		break;
	case CS_PATH_ATTRIBUTE_DEV_MINOR:
		value = MINOR(stat->rdev);
		break;
	case CS_PATH_ATTRIBUTE_PERM:
		value = stat->mode & S_IALLUGO;
		break;
	case CS_PATH_ATTRIBUTE_FSMAGIC:
		value = stat->fsmagic;
		break;
	default:
		return false;
	}
	arg->value[0] = value;
	arg->value[1] = value;
	return true;
}

/**
 * cs_condition - Check condition part.
 *
 * @r:    Pointer to "struct cs_request_info".
 * @cond: Pointer to "struct cs_condition". Maybe NULL.
 *
 * Returns true on success, false otherwise.
 *
 * Caller holds cs_read_lock().
 */
static bool cs_condition(struct cs_request_info *r,
			 const struct cs_condition *cond)
{
	const union cs_condition_element *condp;

	if (!cond)
		return true;
	condp = (typeof(condp)) (cond + 1);
	while ((void *) condp < (void *) ((u8 *) cond) + cond->size) {
		struct cs_cond_arg left;
		struct cs_cond_arg right;
		const enum cs_conditions_index left_op = condp->left;
		const enum cs_conditions_index right_op = condp->right;
		const bool match = !condp->is_not;

		condp++;
		condp += 2; /* left_name, right_name - writeback-only operands */
		if (!cs_cond2arg(&left, left_op, &condp, r) ||
		    !cs_cond2arg(&right, right_op, &condp, r))
			/*
			 * Something wrong (e.g. out of memory or invalid
			 * argument) occurred. We can't check permission.
			 */
			return false;
		if (left.type == CS_ARG_TYPE_NUMBER) {
			if (left_op == CS_ARGV_ENTRY) {
				if (!r->bprm)
					return false;
				else if (right.type == CS_ARG_TYPE_NAME)
					right.group = NULL;
				else if (right.type == CS_ARG_TYPE_GROUP)
					right.name = NULL;
				else
					return false;
				if (cs_check_argv(r, left.value[0],
						  right.group, right.name,
						  match))
					continue;
				return false;
			}
			if (right.type == CS_ARG_TYPE_NUMBER) {
				if ((left.value[0] <= right.value[1] &&
				     left.value[1] >= right.value[0]) == match)
					continue;
				return false;
			}
			if (right.type == CS_ARG_TYPE_GROUP) {
				if (cs_number_matches_group
				    (left.value[0], left.value[1], right.group)
				    == match)
					continue;
				return false;
			}
			if (right.type == CS_ARG_TYPE_BITOP) {
				if (!(left.value[0] & right.value[0]) ==
				    !match)
					continue;
				return false;
			}
			return false;
		}
		if (left.type == CS_ARG_TYPE_NAME) {
			if (right.type == CS_ARG_TYPE_NAME)
				right.group = NULL;
			else if (right.type == CS_ARG_TYPE_GROUP)
				right.name = NULL;
			else
				return false;
			if (left_op == CS_ENVP_ENTRY) {
				if (r->bprm && cs_check_envp
				    (r, left.name, right.group, right.name,
				     match))
					continue;
			} else if (cs_cond_is_path_xattr(left_op)) {
					if (cs_check_path_xattr(r, (left_op - CS_PATH_ATTRIBUTE_START) >> 4, left.name, right.group, right.name, match))
						continue;
			} else if (cs_path_matches_group_or_pattern
				(left.name, right.group, right.name, match))
				continue;

				
			return false;
		}
		if (left.type != CS_ARG_TYPE_NONE)
			return false;
		/* Check IPv4 or IPv6 address expressions. */
		if (left_op == CS_COND_IPARG) {
#ifdef CONFIG_CAITSITH_NETWORK
			if (right.type == CS_ARG_TYPE_GROUP) {
				if (cs_ip_matches_group
				    (r->param.is_ipv6, r->param.ip,
				     right.group) == match)
					continue;
			} else if (right.type == CS_ARG_TYPE_IPV6ADDR) {
				if (r->param.is_ipv6 &&
				    (memcmp(r->param.ip, &right.ip[0],
					    16) >= 0 &&
				     memcmp(r->param.ip, &right.ip[1],
					    16) <= 0) == match)
					continue;
			} else if (right.type == CS_ARG_TYPE_IPV4ADDR) {
				if (!r->param.is_ipv6 &&
				    (memcmp(r->param.ip, &right.ip[0],
					    4) >= 0 &&
				     memcmp(r->param.ip, &right.ip[1],
					    4) <= 0) == match)
					continue;
			}
#endif
			return false;
		}
		if (left_op == CS_HANDLER_PATH) {
			r->handler_path_candidate = right.name;
			continue;
		}
		if (left_op == CS_SELF_DOMAIN_ATTR) {

			if (right.type == CS_ARG_TYPE_NAME)
				right.group = NULL;
			else if (right.type == CS_ARG_TYPE_GROUP)
				right.name = NULL;
			else
				return false;

			const struct cs_domain_attrs *a = cs_current_security()->cs_domain_attrs;
			bool found = false;

			for (u8 i = 0; a && i < a->len; i++) {
				if (cs_path_matches_group_or_pattern(a->names[i], right.group, right.name, true)) {
					found = true;
					break;
				}
			} 
			if (found == match) continue;
			return false;
		}
		if (left_op == CS_TRANSIT_DOMAIN) {
			r->transition_candidate = right.name;
			continue;
		}
		if (left_op == CS_TRANSIT_DOMAIN_ATTR) {
			const u8 count = r->domain_attrs_count;

			if (count >= CS_MAX_DOMAIN_ATTRS)
				return false;
			if (count < CS_MAX_DOMAIN_ATTRS_STATIC) {
				r->domain_attrs_candidates[count] = right.name;
			} else {
				if (!r->domain_attrs_candidates_ext) {
					r->domain_attrs_candidates_ext = kcalloc(CS_MAX_DOMAIN_ATTRS - CS_MAX_DOMAIN_ATTRS_STATIC, 
														sizeof(*r->domain_attrs_candidates_ext),
														GFP_NOFS);
					if (!r->domain_attrs_candidates_ext) {
						r->failed_by_oom = true;
						return false;
					}
				}
				r->domain_attrs_candidates_ext[count - CS_MAX_DOMAIN_ATTRS_STATIC] = right.name;
			}
			r->domain_attrs_count++;
			continue;
		}
		return false;
	}
	return true;
}

/**
 * cs_check_auto_domain_transition - Check "auto_domain_transition" entry.
 *
 * Returns nothing.
 *
 * If "auto_domain_transition" keyword was specified and transition to that
 * domain failed, the current thread will be killed by SIGKILL.
 */
static void cs_check_auto_domain_transition(void)
{
#ifdef CONFIG_CAITSITH_AUTO_DOMAIN_TRANSITION
	struct cs_request_info r = { };

	r.type = CS_MAC_AUTO_DOMAIN_TRANSITION;
	cs_check_acl(&r, true);
#endif
}

/**
 * cs_byte_range - Check whether the string is a \ooo style octal value.
 *
 * @str: Pointer to the string.
 *
 * Returns true if @str is a \ooo style octal value, false otherwise.
 */
static bool cs_byte_range(const char *str)
{
	return *str >= '0' && *str++ <= '3' &&
		*str >= '0' && *str++ <= '7' &&
		*str >= '0' && *str <= '7';
}

/**
 * cs_alphabet_char - Check whether the character is an alphabet.
 *
 * @c: The character to check.
 *
 * Returns true if @c is an alphabet character, false otherwise.
 */
static bool cs_alphabet_char(const char c)
{
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

/**
 * cs_file_matches_pattern2 - Pattern matching without '/' character and "\-" pattern.
 *
 * @filename:     The start of string to check.
 * @filename_end: The end of string to check.
 * @pattern:      The start of pattern to compare.
 * @pattern_end:  The end of pattern to compare.
 *
 * Returns true if @filename matches @pattern, false otherwise.
 */
static bool cs_file_matches_pattern2(const char *filename,
				     const char *filename_end,
				     const char *pattern,
				     const char *pattern_end)
{
	while (filename < filename_end && pattern < pattern_end) {
		char c;

		if (*pattern != '\\') {
			if (*filename++ != *pattern++)
				return false;
			continue;
		}
		c = *filename;
		pattern++;
		switch (*pattern) {
			int i;
			int j;
		case '?':
			if (c == '/') {
				return false;
			} else if (c == '\\') {
				if (cs_byte_range(filename + 1))
					filename += 3;
				else
					return false;
			}
			break;
		case '+':
			if (!isdigit(c))
				return false;
			break;
		case 'x':
			if (!isxdigit(c))
				return false;
			break;
		case 'a':
			if (!cs_alphabet_char(c))
				return false;
			break;
		case '0':
		case '1':
		case '2':
		case '3':
			if (c == '\\' && cs_byte_range(filename + 1)
			    && !strncmp(filename + 1, pattern, 3)) {
				filename += 3;
				pattern += 2;
				break;
			}
			return false; /* Not matched. */
		case '*':
		case '@':
			for (i = 0; i <= filename_end - filename; i++) {
				if (cs_file_matches_pattern2(filename + i,
							     filename_end,
							     pattern + 1,
							     pattern_end))
					return true;
				c = filename[i];
				if (c == '.' && *pattern == '@')
					break;
				if (c != '\\')
					continue;
				if (cs_byte_range(filename + i + 1))
					i += 3;
				else
					break; /* Bad pattern. */
			}
			return false; /* Not matched. */
		default:
			j = 0;
			c = *pattern;
			if (c == '$') {
				while (isdigit(filename[j]))
					j++;
			} else if (c == 'X') {
				while (isxdigit(filename[j]))
					j++;
			} else if (c == 'A') {
				while (cs_alphabet_char(filename[j]))
					j++;
			}
			for (i = 1; i <= j; i++) {
				if (cs_file_matches_pattern2(filename + i,
							     filename_end,
							     pattern + 1,
							     pattern_end))
					return true;
			}
			return false; /* Not matched or bad pattern. */
		}
		filename++;
		pattern++;
	}
	/* Ignore trailing "\*" and "\@" in @pattern. */
	while (*pattern == '\\' &&
	       (*(pattern + 1) == '*' || *(pattern + 1) == '@'))
		pattern += 2;
	return filename == filename_end && pattern == pattern_end;
}

/**
 * cs_file_matches_pattern - Pattern matching without '/' character.
 *
 * @filename:     The start of string to check.
 * @filename_end: The end of string to check.
 * @pattern:      The start of pattern to compare.
 * @pattern_end:  The end of pattern to compare.
 *
 * Returns true if @filename matches @pattern, false otherwise.
 */
static bool cs_file_matches_pattern(const char *filename,
				    const char *filename_end,
				    const char *pattern,
				    const char *pattern_end)
{
	const char *pattern_start = pattern;
	bool first = true;
	bool result;

	while (pattern < pattern_end - 1) {
		/* Split at "\-" pattern. */
		if (*pattern++ != '\\' || *pattern++ != '-')
			continue;
		result = cs_file_matches_pattern2(filename, filename_end,
						  pattern_start, pattern - 2);
		if (first)
			result = !result;
		if (result)
			return false;
		first = false;
		pattern_start = pattern;
	}
	result = cs_file_matches_pattern2(filename, filename_end,
					  pattern_start, pattern_end);
	return first ? result : !result;
}

/**
 * cs_path_matches_pattern2 - Do pathname pattern matching.
 *
 * @f: The start of string to check.
 * @p: The start of pattern to compare.
 *
 * Returns true if @f matches @p, false otherwise.
 */
static bool cs_path_matches_pattern2(const char *f, const char *p)
{
	const char *f_delimiter;
	const char *p_delimiter;

	while (*f && *p) {
		f_delimiter = strchr(f + 1, '/');
		if (!f_delimiter)
			f_delimiter = f + strlen(f);
		p_delimiter = strchr(p + 1, '/');
		if (!p_delimiter)
			p_delimiter = p + strlen(p);
		if (*p == '/' && *(p + 1) == '\\') {
			if (*(p + 2) == '(') {
				/* Check zero repetition. */
				if (cs_path_matches_pattern2(f, p_delimiter))
					return true;
				/* Check one or more repetition. */
				goto repetition;
			}
			if (*(p + 2) == '{')
				goto repetition;
		}
		if ((*f == '/' || *p == '/') && *f++ != *p++)
			return false;
		if (!cs_file_matches_pattern(f, f_delimiter, p, p_delimiter))
			return false;
		f = f_delimiter;
		p = p_delimiter;
	}
	/* Ignore trailing "\*" and "\@" in @pattern. */
	while (*p == '\\' && (*(p + 1) == '*' || *(p + 1) == '@'))
		p += 2;
	return !*f && !*p;
repetition:
	do {
		/* Compare current component with pattern. */
		if (!cs_file_matches_pattern(f + 1, f_delimiter, p + 3,
					     p_delimiter - 2))
			break;
		/* Proceed to next component. */
		f = f_delimiter;
		if (!*f)
			break;
		/* Continue comparison. */
		if (cs_path_matches_pattern2(f, p_delimiter))
			return true;
		f_delimiter = strchr(f + 1, '/');
	} while (f_delimiter);
	return false; /* Not matched. */
}

/**
 * cs_path_matches_pattern - Check whether the given filename matches the given pattern.
 *
 * @filename: The filename to check.
 * @pattern:  The pattern to compare.
 *
 * Returns true if matches, false otherwise.
 *
 * The following patterns are available.
 *   \ooo   Octal representation of a byte.
 *   \*     Zero or more repetitions of characters other than '/'.
 *   \@     Zero or more repetitions of characters other than '/' or '.'.
 *   \?     1 byte character other than '/'.
 *   \$     One or more repetitions of decimal digits.
 *   \+     1 decimal digit.
 *   \X     One or more repetitions of hexadecimal digits.
 *   \x     1 hexadecimal digit.
 *   \A     One or more repetitions of alphabet characters.
 *   \a     1 alphabet character.
 *
 *   \-     Subtraction operator.
 *
 *   /\{dir\}/   '/' + 'One or more repetitions of dir/' (e.g. /dir/ /dir/dir/
 *               /dir/dir/dir/ ).
 *
 *   /\(dir\)/   '/' + 'Zero or more repetitions of dir/' (e.g. / /dir/
 *               /dir/dir/ ).
 */
static bool cs_path_matches_pattern(const struct cs_path_info *filename,
				    const struct cs_path_info *pattern)
{
	const char *f = filename->name;
	const char *p = pattern->name;
	const int len = pattern->const_len;
	/* If @pattern doesn't contain pattern, I can use strcmp(). */
	if (len == pattern->total_len)
		return !cs_pathcmp(filename, pattern);
	/* Compare the initial length without patterns. */
	if (len) {
		if (strncmp(f, p, len))
			return false;
		f += len - 1;
		p += len - 1;
	}
	return cs_path_matches_pattern2(f, p);
}

/**
 * cs_clear_request_info - Release memory allocated during permission check.
 *
 * @r: Pointer to "struct cs_request_info".
 *
 * Returns nothing.
 */
void cs_clear_request_info(struct cs_request_info *r)
{
	u8 i;
	/*
	 * r->obj.pathname[0] (which is referenced by r->obj.s[0]) and
	 * r->obj.pathname[1] (which is referenced by r->obj.s[1]) may contain
	 * pathnames allocated using cs_populate_patharg() or cs_mount_acl().
	 * Their callers do not allocate memory until pathnames becomes needed
	 * for checking condition or auditing requests.
	 *
	 * r->obj.s[2] and r->obj.s[3] are used by
	 * cs_mount_acl()/cs_env_perm() and are allocated/released by their
	 * callers.
	 */
	for (i = 0; i < 2; i++) {
		kfree(r->obj.pathname[i].name);
		r->obj.pathname[i].name = NULL;
	}
	kfree(r->exename.name);
	r->exename.name = NULL;

	cs_put_domain_attrs(r->domain_attrs);
	r->domain_attrs = NULL;
	kfree(r->domain_attrs_candidates_ext);
	r->domain_attrs_candidates_ext = NULL;
	r->domain_attrs_count = 0;
}
