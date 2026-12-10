# Safety

Read this before you connect connector-harness to any controller, robot or server.

1. **Read-only by design.** This package only reads values. It has no function that writes
   values, forces points, downloads programs, or changes controller or robot modes. A read
   still puts load on a device and its network. Keep the poll interval sensible. Some
   devices change or clear a value when it is read (for example latched or read-to-clear
   registers); check the device manual before you read an address. On S7-1200 and S7-1500
   controllers the S7 connector needs PUT/GET access, and PUT/GET access also lets any
   client on the network write, so restrict it on the PLC side.

2. **Get site permission and follow change control.** Connect only to equipment you are
   authorised to access, with the permission of the site owner, and follow the site's change
   control and network rules. Adding a new client to a control network is a change.

3. **Not for safety functions or control decisions.** Do not use this package, or any value it
   returns, as part of a safety function, an interlock, or an automatic control decision. A
   value read in software does not prove what a physical device is doing. A failed read is
   not a FALSE. A timestamp does not prove that two values were taken at the same moment.

4. **Operator responsibility.** You are responsible for how you use this package and for the
   decisions you make with what it returns. Physical checks need qualified people and the
   site's own procedures.

5. **Forks that add writes are not this project.** A modified version that writes, forces,
   downloads or changes modes is a different project. Do not report it as this one.
