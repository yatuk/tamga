# AGPL-3.0 for a company that runs Tamga

**This is not legal advice. Ask your lawyer.** It is a reading of the licence
by the people who run the project's documentation, written so that you can
ask your lawyer better questions. Where the licence text and this page
disagree, the text in [`LICENSE`](../LICENSE) wins, and where the text is
open to more than one reading this page says so.

Tamga is under the GNU Affero General Public License, version 3, and under
nothing else: there is no commercial licence and no second edition
([CHANGELOG.md](../CHANGELOG.md), v0.9.0, Licence). The section numbers
below are those of the licence.

## The short version

| What you do | What the licence asks |
|---|---|
| Run Tamga as it is, for your own staff and applications | Nothing to publish or send anyone |
| Change Tamga and use it only inside the company | Possibly an offer of your version's source to its users (section 13), read below |
| Change Tamga and let people outside your company use it over a network | Offer them the source of your version (section 13) |
| Hand a copy of Tamga, changed or not, to another company | The conditions of sections 4 to 6 |

## Running it unmodified

Section 2 affirms an unlimited permission to run the unmodified Program.
Section 13, the network clause, applies only to a version you modify, so a company that runs the released code without changing it has
nothing to offer anyone: not its employees, not its customers whose requests
pass through it.

Configuration is not a modification. Section 0 defines to "modify" a work as
to copy from or adapt all or part of it. A policy file, `.env`, Helm values
and the keys and patterns you create in the console are inputs the program
reads; they do not change its code. That is the reading of this page and
the usual one, and it is what your lawyer should confirm. Two cautions:

- The policy templates in [`proxy/policies/templates/`](../proxy/policies/templates/)
  and the shipped policy are files of the repository, under the same
  licence. Editing your copy and keeping it to yourself is not a problem.
  Giving your edited copy to someone else is conveying a work based on
  them (below).
- Code you add so that Tamga loads it, for example a custom scanner
  ([scanner-development.md](scanner-development.md)), is not configuration.
  Treat it as a modification.

Running Tamga on a cloud provider's machines, or having a contractor operate
it, is allowed when they do so "exclusively on your behalf, under your
direction and control" (section 2, second paragraph). Make sure your
contract with them says that.

## Modifying it for internal use

Section 2 lets you make, run and propagate covered works that you do not
convey, without conditions, and section 0 says that mere interaction with a
user through a network, with no transfer of a copy, is not conveying. That
would settle internal modification, but section 13 begins "Notwithstanding
any other provision of this License": if you modify the Program, your
version must prominently offer every user who interacts with it remotely
through a computer network (if your version supports such interaction) an
opportunity to receive its Corresponding Source, from a network server, at
no charge.

The open question is whether your own staff and your own applications are
"users interacting with it remotely". Tamga has a network interface (the
proxy on port 8443, the console), people use the console, and applications
send requests to it, so a careful reading says yes. A narrower reading says
that employees of the one legal entity that runs it are not remote users
in the sense of the clause. This page does not settle that. The cautious
course, which costs little for a company that already has an internal code
host, is to treat everyone who can reach your modified Tamga as a user:

- keep the modified source (the whole Corresponding Source of section 1:
  what is needed to build, install and run it, including scripts) in a
  repository they can read;
- tell them where it is, in a way they see: for example a link on the
  console's sign-in page, in the place a user would look for it;
- keep it current: the offer is for the version they are using.

Modifications to the console count too. The Corresponding Source is the
source of the whole work, not only of the part you changed.

## Modifying it and offering it to others

If other companies, customers or the public use your modified Tamga over a
network (a hosted service, a managed security product, a proxy you run for a
client), the clause applies to them with no doubt about the word "users".
Offer them the Corresponding Source of your version, free of charge, from a
server, and keep the licence notices (section 5, conditions a to d: a notice that you
modified it, with a date; a notice that it is under this licence; the whole
work under this licence; and the legal notices of an interactive interface).

Section 5 also applies if you hand someone a copy, as does section 6 for a
built image or binary: you must make the Corresponding Source available
with it or by a written offer. Handing a copy to a subsidiary or a partner is
conveying unless they are just running it for you under section 2, so ask
your lawyer how your corporate structure falls here.

## Combining it with your own software

A separate program that talks to Tamga over HTTP, such as your application
calling the proxy, is not part of it. Section 5, on aggregates, says that
putting a covered work next to other independent works does not make the
licence apply to them. Software you compile into Tamga or load into its
process is different, as above.

## What the licence does not require

- It does not require you to publish your policy files, your keys, your
  logs, your prompts or the data that passes through Tamga. Section 2: the
  output of running a covered work is covered only if it is itself a covered
  work, and request data is not.
- It does not ask you to contribute changes back. Contributions are welcome
  ([CONTRIBUTING.md](../CONTRIBUTING.md)) and come in under the same licence.
- It gives you no warranty and the project gives none: sections 15 and 16.

## Questions for your lawyer

1. Is a policy, a template we edited, or a custom scanner a modification?
2. If we modify Tamga for internal use, are our employees and our own
   applications "users interacting with it remotely" in our country?
3. Does our operator, cloud provider or integrator run it "exclusively on
   our behalf"?
4. If a group company or a customer uses our modified version, are we
   conveying, or offering it over a network?
5. How do we meet "prominently offer" and "Corresponding Source" for the
   container images we build?
6. Does any other licence we hold (a procurement rule, a customer contract)
   conflict with AGPL for our use?
