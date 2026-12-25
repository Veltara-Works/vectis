# Never let a client name a file or shared-memory object for rspamd to read
# (File/Path/Shm headers). Vectis always sends the message itself, and the proxy
# port is reachable from other containers. rspamd 4.3 still defaults this to true.
allow_file_and_shm_inputs = false;
