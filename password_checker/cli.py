
"""Command-line interface for the Password Strength Checker."""

import getpass
import sys

from password_checker.analyser import analyse_password


BAR_WIDTH = 20


def print_report(report):

    """Display password analysis results."""

    filled = round((report.score / 4) * BAR_WIDTH)

    bar = "#" * filled + "-" * (BAR_WIDTH - filled)

    print("\n" + "=" * 54)
    print("                 PASSWORD ANALYSIS")
    print("=" * 54)

    print(f"Strength:          {report.label}")
    print(f"Security score:    {report.score}/4")
    print(f"Progress:          [{bar}]")
    print(f"Estimated guesses: {report.guesses:,}")
    print(f"Estimated crack time: {report.crack_time}")

    print("\nSUPPLEMENTARY SECURITY CHECKS")
    print("-" * 54)

    for description, passed in report.checks.items():

        status = "PASS" if passed else "CHECK"

        print(f"[{status:5}] {description}")

    if report.feedback:

        print("\nSUGGESTIONS")
        print("-" * 54)

        for suggestion in report.feedback:
            print(f"- {suggestion}")

    else:

        print("\nExcellent! No additional suggestions.")

    print("\nIMPORTANT INFORMATION")

    for warning in report.warnings:
        print(f"- {warning}")

    print("=" * 54)


def main():

    """Run the password checker."""

    print("=" * 54)
    print("             PASSWORD STRENGTH CHECKER")
    print("=" * 54)

    print("\nAnalyse your password and check its security.")
    print("Your password is not saved or transmitted.")
    print("Press CTRL+C to exit.")

    while True:

        try:

            password = getpass.getpass(
                "\nEnter a password to analyse: "
            )

            if not password:

                print("Please enter a password.")
                continue

            report = analyse_password(password)

            # Remove the local reference before displaying results
            del password

            print_report(report)

        except (KeyboardInterrupt, EOFError):

            print("\n\nThank you for using Password Strength Checker!")
            break

        except (TypeError, ValueError) as error:

            print(f"\nInput error: {error}")

        except Exception as error:

            print(f"\nUnexpected error: {error}", file=sys.stderr)
            break


if __name__ == "__main__":
    main()
