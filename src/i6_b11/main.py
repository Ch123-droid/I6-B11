"""Point d'entrée du système."""

from __future__ import annotations

import logging
import random
import sys

from i6_b11 import __version__
from i6_b11.config import ConfigError, Settings

logger = logging.getLogger("i6_b11")


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        settings = Settings.from_env()
    except ConfigError as exc:
        logger.error("Configuration invalide : %s", exc)
        return 2

    random.seed(settings.random_seed)  # reproductibilité (règle 4)
    logger.info("I6-B11 v%s : environnement prêt.", __version__)
    logger.info(
        "Fournisseur=%s modèle=%s température=%s",
        settings.llm_provider,
        settings.llm_model or "(à définir dans .env)",
        settings.llm_temperature,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
