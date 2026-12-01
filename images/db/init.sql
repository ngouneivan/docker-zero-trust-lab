-- Données fictives de démonstration
CREATE TABLE commandes (
    id       SERIAL PRIMARY KEY,
    client   TEXT NOT NULL,
    produit  TEXT NOT NULL,
    montant  NUMERIC(10, 2) NOT NULL
);

INSERT INTO commandes (client, produit, montant) VALUES
    ('Client A', 'Clavier mécanique', 89.90),
    ('Client B', 'Écran 27 pouces', 249.00),
    ('Client C', 'Casque audio', 59.50),
    ('Client D', 'Station d''accueil USB-C', 129.00);
