# Separate Windows Wintun adapters from packet sessions

The Windows service needs to prepare an adapter ahead of a profile and reuse
it between profiles with different aliases and MTUs. Wintun 0.14.1 and the
pinned Go binding expose separate adapter creation, session start, session
end and adapter teardown. The pinned WireGuard and tun2socks TUN wrappers
combine those lifetimes.

The service owns a single adapter and opens a separate packet session for
each VPN connection. The packet I/O uses the pinned Go binding and
tun2socks' existing I/O-based endpoint. Forking both upstream wrappers would
reuse their packet loop and add two dependency forks to maintain. Holding
the current wrapper open would leave its packet session running while idle.

Create service adapters under a private alias. Wintun can rename a competing
interface when its create call encounters a duplicate alias. Apply the profile
alias separately by GUID, reject an occupied name, and verify the adapter GUID
and LUID before configuring the interface. Apply the profile MTU to its packet
endpoint and the Windows IP interface. Teardown clears session network settings
and removes the kill-switch permit before the adapter can return to idle.

Store the preference as the `WintunAdapterMode` string under the BimeronCore
SCM service's `Parameters` registry key. An absent value selects `precreate`.
The registry keeps the preference with the service registration and avoids
introducing a separate settings file and ACL. The installed service applies
changes to the next Wintun connection.
