struct user {
	
	char *name;
};
	
struct process {
	u32 pid;
	struct user *user;
};
