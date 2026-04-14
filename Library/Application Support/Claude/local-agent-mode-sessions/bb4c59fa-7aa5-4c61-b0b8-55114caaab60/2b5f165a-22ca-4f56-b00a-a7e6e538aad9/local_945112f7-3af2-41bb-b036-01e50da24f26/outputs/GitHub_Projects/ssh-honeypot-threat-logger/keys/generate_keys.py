"""
SSH Host Key Generation Script
Generates RSA host keys for the honeypot server.
"""

import argparse
import logging
import os
import sys
from pathlib import Path

import paramiko


def generate_host_keys(
    output_dir: str = "keys",
    key_bits: int = 2048,
    force: bool = False,
) -> None:
    """
    Generate SSH host keys.

    Args:
        output_dir: Directory to save keys
        key_bits: RSA key size in bits
        force: Overwrite existing keys
    """
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s - %(levelname)s - %(message)s",
    )

    logger = logging.getLogger(__name__)

    # Create output directory
    os.makedirs(output_dir, exist_ok=True)

    key_path = os.path.join(output_dir, "ssh_host_key")
    pub_path = os.path.join(output_dir, "ssh_host_key.pub")

    # Check if keys already exist
    if os.path.exists(key_path) and not force:
        logger.info(f"Host key already exists: {key_path}")
        logger.info("Use --force to overwrite")
        return

    try:
        logger.info(f"Generating {key_bits}-bit RSA host key...")
        key = paramiko.RSAKey.generate(bits=key_bits)

        # Save private key
        key.write_private_key_file(key_path)
        os.chmod(key_path, 0o600)  # Restrict permissions
        logger.info(f"Private key saved: {key_path}")

        # Save public key
        with open(pub_path, "w") as f:
            f.write(f"ssh-rsa {key.get_base64()} honeypot@localhost\n")
        os.chmod(pub_path, 0o644)
        logger.info(f"Public key saved: {pub_path}")

        # Print key info
        logger.info(f"Key fingerprint: {key.get_base64()[:32]}...")
        logger.info("Keys generated successfully!")

    except Exception as e:
        logger.error(f"Error generating keys: {e}")
        sys.exit(1)


def main() -> None:
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="Generate SSH host keys for honeypot"
    )
    parser.add_argument(
        "--output-dir", "-o",
        default="keys",
        help="Output directory (default: keys)",
    )
    parser.add_argument(
        "--bits", "-b",
        type=int,
        default=2048,
        help="RSA key size in bits (default: 2048)",
    )
    parser.add_argument(
        "--force", "-f",
        action="store_true",
        help="Overwrite existing keys",
    )

    args = parser.parse_args()

    generate_host_keys(
        output_dir=args.output_dir,
        key_bits=args.bits,
        force=args.force,
    )


if __name__ == "__main__":
    main()
