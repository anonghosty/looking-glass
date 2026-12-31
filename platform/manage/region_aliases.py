# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Make the 54 African region maps (static/data/adm1/<ISO2>.json) match the region names found in the reports.

The reports' "region" field comes from IP geolocation, which names first-level subdivisions after ISO 3166-2
(often in the local language: "Alger", "Al Qāhirah") or in English ("Algiers", "Cairo Governorate"), and sometimes
uses newer subdivisions than the map (Algeria's 58 provinces vs 48 on the map, Kavango East / West in Namibia).
The map files come from geoBoundaries, whose names are mostly English and whose ISO codes are not always right.

For every region on every map this script adds:
  name     display name (repaired: truncated or garbled names are replaced by the ISO name)
  iso      the ISO 3166-2 codes it covers
  aliases  normalised names that count as this region: the map name, the ISO name, sub-units whose ISO parent is
           this region (e.g. Burkina Faso's provinces), newer subdivisions carved out of it (EXTRA below), and
           common English / local alternatives (EXTRA)
  label    [lon, lat] of a point well inside the region's largest part, for its label

Needs the iso-codes package (/usr/share/iso-codes/json/iso_3166-2.json). fetch_world_boundaries.py runs it after downloading.
Usage: python3 manage/region_aliases.py [ISO2 ...]   prints, per country, ISO subdivisions that matched no region.
The region maps are checked by the daily code check like the code. After rewriting maps in the platform's own
static/data/adm1, this records the SHA-256 of each in <platform>/.local_fingerprints and in the audit log
(deploy/stale_files.py, record_tool_run), so the check accepts them; Settings → Code check lists them.
"""
import difflib
import json
import os
import re
import sys
import unicodedata

D = os.path.join(os.path.dirname(__file__), "..", "static", "data", "adm1")
ISO_FILE = "/usr/share/iso-codes/json/iso_3166-2.json"
# the same list as normRegion() in the browser (static/js/services.js, static/js/settings.js)
SUFFIXES = (" REGION", " PROVINCE", " STATE", " GOVERNORATE", " COUNTY", " DISTRICT", " PREFECTURE", " DEPARTMENT", " WILAYA", " ATOLL")

# alternatives the ISO list does not have: newer subdivisions -> the map region they were carved out of,
# and English / local names used by geolocation databases.  {ISO2: {map region name (any spelling): [aliases]}}
EXTRA = {
    "DZ": {  # 2019/2021: ten southern provinces split off (ISO has 58, the map 48)
        "Adrar": ["Timimoun", "Bordj Badji Mokhtar"], "Tamanrasset": ["In Salah", "In Guezzam", "Ain Salah", "Ain Guezzam", "Tamanghasset"],
        "Ouargla": ["Touggourt"], "Illizi": ["Djanet"], "El Oued": ["El M'Ghair", "El Meghaier"], "Ghardaia": ["El Meniaa", "El Menia"],
        "Biskra": ["Ouled Djellal"], "Béchar": ["Beni Abbes", "Béni Abbès"], "Algiers": ["Alger", "Al Jazair"], "Oran": ["Wahran"],
    },
    # English map names <-> ISO (local) names
    "EG": {"North Sinai": ["Shamal Sina'", "Shamal Sina"], "South Sinai": ["Janub Sina'", "Janub Sina"], "Red Sea": ["Al Bahr al Ahmar"],
           "New Valley": ["Al Wadi al Jadid"], "Alexandria": ["Al Iskandariyah"], "Ismailia": ["Al Isma'iliyah"], "Suez": ["As Suways"],
           "Gharbiyya": ["Al Gharbiyah", "Gharbia"], "Faiyum": ["Al Fayyum", "Fayoum"], "Beni Suef": ["Bani Suwayf"], "Minya Governate": ["Al Minya", "Minya"],
           "Sohag": ["Suhaj"], "Qena": ["Qina"], "Luxor Governate": ["Al Uqsur", "Luxor"], "Giza": ["Al Jizah"], "Monufia": ["Al Minufiyah", "Menofia"],
           "Beheira": ["Al Buhayrah"], "Cairo": ["Al Qahirah"], "Qalyubia": ["Al Qalyubiyah"], "Dakahlia": ["Ad Daqahliyah"], "Damietta": ["Dumyat"],
           "Kafr el-Sheikh": ["Kafr ash Shaykh"], "Port Said": ["Bur Sa'id", "Bur Said"], "Al Sharqia": ["Ash Sharqiyah", "Sharqia"], "Aswan": ["Aswan"],
           "Matrouh": ["Matruh"], "Asyut": ["Asyut"]},
    "ER": {"Anseba": ["Ansaba"], "Debub": ["Al Janubi", "Southern"], "Maekel": ["Al Awsat", "Central"], "Northen Red Sea": ["Shimali al Bahri al Ahmar", "Northern Red Sea"],
           "Southern Red Sea": ["Janubi al Bahri al Ahmar"], "Gash-Barka": ["Gash Barka"]},
    "LY": {"Ghadamis": ["Nalut"], "Ash Shati'": ["Wadi ash Shati'", "Wadi ash Shati"], "Tajura' wa an Nawahi al Arba": ["Tarabulus", "Tripoli"],
           "Al Qubbah": ["Darnah", "Derna"], "Mizdah": ["Al Jabal al Gharbi", "Nafusa Mountains"], "Ajdabiya": ["Al Wahat"], "Benghazi": ["Banghazi"]},
    "SO": {"Middle Shebelle": ["Shabeellaha Dhexe"], "Lower Shebelle": ["Shabeellaha Hoose"], "Middle Juba": ["Jubbada Dhexe"], "Lower Juba": ["Jubbada Hoose"],
           "Banadir": ["Mogadishu"], "Galguduud": ["Galgaduud"]},
    "BJ": {"Kouffo": ["Couffo"], "Atlantique": ["Atlantique"], "Oueme": ["Ouémé"]},
    "CD": {"Kinshasa": ["Kinshasa City"], "Upper Uele": ["Haut-Uele", "Haut-Uélé"], "Lower Uele": ["Bas-Uele", "Bas-Uélé"], "North Kivu": ["Nord-Kivu"],
           "South Kivu": ["Sud-Kivu"], "Central Kasai": ["Kasai-Central", "Kasaï Central"]},
    "CF": {"Sangha-Mbaéré": ["Sangha"], "Mambéré-Kadéï": ["Haute-Sangha / Mambéré-Kadéï", "Haute-Sangha"], "Nana-Grébizi": ["Gribingui"], "Kémo": ["Kémo-Gribingui"]},
    "ET": {"Addis Ababa": ["Adis Abeba"], "SNNPR": ["Southern Nations, Nationalities and Peoples", "Southern Nations", "Sidama", "Southwest Ethiopia Peoples",
           "South West Ethiopia Peoples", "Central Ethiopia", "South Ethiopia"], "Hareri": ["Harari People", "Harari"], "Tigray": ["Tigrai"],
           "Beneshangul Gumu": ["Benishangul-Gumuz", "Benshangul-Gumaz"], "Oromia": ["Oromiya"], "Somali": ["Sumale"], "Gambela Peoples": ["Gambela", "Gambella"]},
    "LS": {"Butha-Buthe": ["Botha-Bothe"]},
    "ML": {"Tombouctou": ["Taoudénit", "Taoudenni", "Timbuktu"], "Gao": ["Ménaka", "Menaka"], "Koulikouro": ["Koulikoro"], "Segou": ["Ségou"]},
    "MR": {"Nouakchott Sud": ["Nouakchott Ouest", "Nouakchott Nord", "Nouakchott"]},
    "SC": {"Outer Islands": ["Outer Islands"], "La Digue and Inner Islands": ["La Digue", "Inner Islands"], "La Rivière Anglaise": ["English River", "La Riviere"],
           "Roche Caiman": ["Ile Perseverance I", "Ile Perseverance II", "Perseverance"]},
    "SL": {"Northern": ["North Western", "North West"], "Western Area": ["Western Area Urban", "Western Area Rural", "Freetown"]},
    "TD": {"N'Djamena": ["Ville de Ndjamena", "Ndjamena", "N'Djamena"]},
    "TN": {"El Kef": ["Le Kef", "Kef"]},
    "TZ": {"Pwani": ["Coast"], "Zanzibar South & Central": ["Zanzibar South", "Zanzibar Central/South"], "North Pemba": ["Pemba North"],
           "South Pemba": ["Pemba South"], "Zanzibar Urban/West": ["Zanzibar West", "Zanzibar Urban"], "Zanzibar North": ["Zanzibar North"],
           "Mbeya": ["Songwe"], "Dar es Salaam": ["Dar-es-Salaam"]},
    "BW": {"North-East": ["Francistown"], "South-East": ["Gaborone", "Lobatse"], "Southern": ["Jwaneng"], "Central": ["Selibe Phikwe", "Sowa Town", "Sowa"]},
    "GM": {"Mansakonko": ["Lower River"], "Janjanbureh": ["Central River"], "Kuntaur": [], "Kerewan": ["North Bank"], "Basse": ["Upper River"],
           "Brikama": ["Western"], "Kanifing": ["Kanifing"]},
    "ST": {"São Tomé": ["Água Grande", "Cantagalo", "Caué", "Lembá", "Lobata", "Mé-Zóchi"], "Príncipe": ["Pagué", "Autonomous Region of Principe"]},
    # older provinces above the map's regions: the region of the provincial capital
    "MG": {"Analamanga": ["Antananarivo"], "Atsinanana": ["Toamasina"], "Matsiatra Ambony": ["Fianarantsoa", "Haute Matsiatra"], "Boeny": ["Mahajanga"],
           "Atsimo-Andrefana": ["Toliara", "Toliary"], "Diana": ["Antsiranana"]},
    "GW": {"Bafatá": ["Leste"], "Cacheu": ["Norte"], "Tombali": ["Sul"]},
    "NA": {"Kavango": ["Kavango East", "Kavango West"], "Caprivi": ["Zambezi"], "Karas": ["//Karas", "Kharas"]},
    "MA": {"Casablanca-Settat": ["Grand Casablanca", "Chaouia-Ouardigha", "Doukkala-Abda"], "Rabat-Salé-Kénitra": ["Rabat-Sale-Zemmour-Zaer", "Gharb-Chrarda-Beni Hssen"],
           "Fès-Meknès": ["Fes-Boulemane", "Meknes-Tafilalet", "Taza-Al Hoceima-Taounate"], "Marrakesh-Safi": ["Marrakech-Tensift-Al Haouz", "Marrakech-Safi"],
           "Tangier-Tetouan-Al Hoceima": ["Tanger-Tetouan", "Tanger-Tetouan-Al Hoceima"], "Souss-Massa": ["Souss-Massa-Draa"],
           "Béni Mellal-Khénifra": ["Tadla-Azilal"], "Oriental": ["L'Oriental"]},
    "CM": {"Far North": ["Extreme-Nord", "Extreme North"], "North": ["Nord"], "North-West": ["Nord-Ouest"], "South": ["Sud"], "South-West": ["Sud-Ouest"],
           "East": ["Est"], "West": ["Ouest"], "Littoral": ["Littoral"], "Centre": ["Centre"]},
    "NE": {"Tahoua/Agadez": ["Tahoua", "Agadez"], "Zinder/Diffa": ["Zinder", "Diffa"], "Dossa": ["Dosso"], "Tillaberi": ["Tillabéri"]},
    "CI": {"District Autonome D'Abidjan": ["Abidjan"], "District Autonome De Yamoussoukro": ["Yamoussoukro"]},
    "SN": {"Dakar": ["Dakar"]},
    "KE": {"Nairobi": ["Nairobi City", "Nairobi Province"]},
    "NG": {"Abuja Federal Capital Territory": ["Federal Capital Territory", "FCT", "Abuja"]},
    "ZA": {"KwaZulu-Natal": ["KwaZulu Natal", "Natal"], "Gauteng": ["Gauteng"], "Northern Cape": ["Nothern Cape"]},
    "SD": {"Khartoum": ["Al Khartum"]},
    "SS": {"Central Equatoria": ["Central Equatoria"]},
    "UG": {"Central Region": ["Central", "Kampala"], "Eastern Region": ["Eastern"], "Northern Region": ["Northern"], "Western Region": ["Western"]},
    "GH": {"Bono Region": ["Brong-Ahafo"], "Northern Region": ["Northern"], "Volta Region": ["Volta"], "Western Region": ["Western"]},
    # misspelt in the source and corrected (fetch_world_boundaries.CORRECTIONS): a match saved in Settings may point to the old name
    "AR": {"La Rioja": ["La Roja"], "Buenos Aires": ["Ciudad Autónoma de Buenos Aires"]}, "BD": {"Rajshahi": ["Rajshani"]}, "GY": {"Barima-Waini": ["Barina-Waini"]},
    "NI": {"North Caribbean Coast Autonomous Region": ["North Carribean Coast Autonomous"]},
    "BR": {"Rio de Janeiro": ["Rio de Jeneiro"], "Rio Grande do Norte": ["Rio Granda do Norte"]},
    "TM": {"Ahal": ["Ahai", "Aşgabat", "Ashgabat"]},
    "CN": {"Guangdong Province": ["Guangzhou"]},
    # Units the map does not have and cities it draws inside a region (named after both then: RENAME). Each claim that a unit lies in a
    # region is a town in tests/region_map_sources.json: its point, the page it was read on and the region drawn there. Without one: Naso Tjër Di,
    # made in 2020 "from the territory of Changuinola, in the province of Bocas del Toro" (en.wikipedia.org/wiki/Naso_Tjër_Di_Comarca, read 2026-12-29).
    # Oman: Al Batinah and Ash Sharqiyah were split in 2011 (en.wikipedia.org/wiki/ISO_3166-2:OM, read 2026-12-29)
    "KZ": {"Almaty": ["Almaty City", "Zhetisū oblysy", "Jetisu"], "East Kazakhstan": ["Abay oblysy", "Abai"], "Karaganda": ["Ulytaū oblysy", "Ulytau"], "South Kazakhstan": ["Shymkent"]},
    "ME": {"Podgorica Municipality": ["Tuzi", "Zeta"]}, "PA": {"Provincia de Bocas del Toro": ["Naso Tjër Di"]}, "UZ": {"Tashkent": ["Tashkent City"]}, "TW": {"Hsinchu": ["Hsinchu City"], "Chiayi": ["Chiayi City"], "Taipei": ["Taipei City", "New Taipei", "New Taipei City"]},
    "UA": {"Kyiv": ["Kyiv City", "Kyiv Oblast"]}, "LA": {"Vientiane": ["Vientiane Capital"]},
    "HR": {"Zagreb": ["City of Zagreb", "Grad Zagreb"]}, "PE": {"Lima": ["Municipalidad Metropolitana de Lima"]},
    "HU": {"Pest": ["Budapest"]}, "KG": {"Chuy": ["Bishkek", "Bishkek Shaary"], "Osh": ["Osh Shaary"]}, "MM": {"Mandalay": ["Nay Pyi Taw", "Naypyitaw", "Naypyidaw"], "Sagaing": ["Saigang"]},
    "TT": {"Tunapuna-Piarco": ["Arima"]}, "KP": {"North Hwanghae": ["Kaeseong", "Kaesong"], "North Hamgyong": ["Raseon", "Rason"]},
    "YE": {"Sanaa City": ["Amānat al ‘Āşimah [city]", "Amanat Al Asimah"], "Sanʿaʾ": ["Sanaa"]},
    "OM": {"Az Zahirah": ["Al Buraymī", "Al Buraimi"], "Al Batinah": ["Janūb al Bāţinah", "Shamāl al Bāţinah"], "Ash Sharqiyah": ["Janūb ash Sharqīyah", "Shamāl ash Sharqīyah"]},
    # The map draws larger units than the reports name, or writes them in another language. IT: its five areas and the regions in each
    # (en.wikipedia.org/wiki/NUTS_statistical_regions_of_Italy, read 2026-12-29; Umbria, Marche and Lazio lie in Centro as drawn). The spellings
    # "The Marches", "Basilicate", "Central Jutland", "Brussels Capital", "Flanders" and "Wallonia" are those of the region file of 2026-12-01:
    # nearly all of its positions with such a name lie in the outline it leads to
    "IT": {"Nord-Ovest": ["Piemonte", "Piedmont", "Valle d'Aosta", "Aosta Valley", "Liguria", "Lombardia", "Lombardy"],
           "Nord-Est": ["Trentino-Alto Adige", "Trentino-Alto Adige/Südtirol", "Trentino", "South Tyrol", "Veneto", "Friuli-Venezia Giulia", "Friuli Venezia Giulia", "Emilia-Romagna"],
           "Centro": ["Toscana", "Tuscany", "Umbria", "Marche", "The Marches", "Lazio"],
           "Sud": ["Abruzzo", "Molise", "Campania", "Puglia", "Apulia", "Basilicata", "Basilicate", "Calabria"], "Isole": ["Sicilia", "Sicily", "Sardegna", "Sardinia"]},
    "BE": {"Brussels Hoofdstedelijk": ["Brussels Capital"], "Vlaams Gewest": ["Flanders"], "Wallonne Gewest": ["Wallonia"]},
    "CL": {"Región de La Araucanía": ["Araucanía"]},
    # Names in English and in the country's own languages, each as its page gives it (read 2026-12-29); where the letters ø, æ or ł are written
    # o, ae or l, that spelling too. A country on the list of outlines (reference/region_outlines.json) is measured again when its map changes.
    # en.wikipedia.org/wiki/... DK: Regions_of_Denmark. DE: States_of_Germany, Bremen_(state). AT: States_of_Austria, Salzburg_(state). FR: Regions_of_France, Rhône-Alpes (part of the new region since 2016)
    "DK": {"Hovedstaden": ["Capital Region of Denmark"], "Midtjylland": ["Central Jutland", "Central Denmark", "Mid Jutland"], "Nordjylland": ["North Denmark", "North Jutland"],
           "Sjælland": ["Sjaelland", "Region Zealand", "Zealand"], "Syddanmark": ["Region of Southern Denmark", "Southern Denmark"]},
    "DE": {"Bayern": ["Bavaria"], "Hessen": ["Hesse"], "Niedersachsen": ["Lower Saxony"], "Nordrhein-Westfalen": ["North Rhine-Westphalia"], "Rheinland-Pfalz": ["Rhineland-Palatinate"],
           "Sachsen": ["Saxony"], "Sachsen-Anhalt": ["Saxony-Anhalt"], "Thüringen": ["Thuringia"], "Mecklenburg-Vorpommern": ["Mecklenburg-Western Pomerania"],
           "Bremen": ["Land Bremen", "State of Bremen", "Free Hanseatic City of Bremen"]},
    "AT": {"Kärnten": ["Carinthia"], "Niederösterreich": ["Lower Austria"], "Steiermark": ["Styria"], "Tirol": ["Tyrol"], "Oberösterreich": ["Upper Austria"], "Wien": ["Vienna"],
           "Salzburg": ["State of Salzburg", "Land Salzburg"]},
    "FR": {"Bretagne": ["Brittany"], "Corse": ["Corsica"], "Normandie": ["Normandy"], "Occitanie": ["Occitania"], "Nouvelle-Aquitaine": ["New Aquitaine"], "Auvergne-Rhône-Alpes": ["Rhône-Alpes"]},
    # FI: Regions_of_Finland, North_Savo, South_Savo; Southwest_Finland (2 Dec 2026): Finland Proper until 2019; Kanta-Häme (30 Oct 2026): also Tavastia Proper;
    # Northern_Ostrobothnia: that address leads to North Ostrobothnia
    "FI": {"Lapland": ["Lappi", "Lappland"], "Northern Ostrobothnia": ["North Ostrobothnia", "Pohjois-Pohjanmaa", "Norra Österbotten"], "Kainuu": ["Kajanaland"],
           "North Karelia": ["Pohjois-Karjala", "Norra Karelen"], "Northern Savonia": ["North Savo", "Pohjois-Savo", "Norra Savolax"], "Southern Savonia": ["South Savo", "Etelä-Savo", "Södra Savolax"],
           "South Karelia": ["Etelä-Karjala", "Södra Karelen"], "Central Finland": ["Keski-Suomi", "Mellersta Finland"], "South Ostrobothnia": ["Etelä-Pohjanmaa", "Södra Österbotten"],
           "Ostrobothnia": ["Pohjanmaa", "Österbotten"], "Keski-Pohjanmaa": ["Central Ostrobothnia", "Mellersta Österbotten"], "Pirkanmaa": ["Birkaland"], "Päijät-Häme": ["Päijänne-Tavastland"],
           "Tavastia Proper": ["Kanta-Häme", "Egentliga Tavastland"], "Kymenlaakso": ["Kymmenedalen"], "Uusimaa": ["Nyland"], "Finland Proper": ["Southwest Finland", "Varsinais-Suomi", "Egentliga Finland"],
           "Åland Islands": ["Åland", "Ahvenanmaa"]},
    # CZ: each region's own page (Plzeň_Region and so on); Prague: Central_Bohemian_Region
    "CZ": {"Hlavní město Praha": ["Praha", "Prague"], "Středočeský kraj": ["Central Bohemian"], "Jihočeský kraj": ["South Bohemian"], "Plzeňský kraj": ["Plzeň"],
           "Moravskoslezský kraj": ["Moravian-Silesian"]},
    # GR: the pages of the administrations (Decentralized_Administration_of_Macedonia_and_Thrace and so on): the regions each holds
    "GR": {"Macedonia-Thrace": ["Macedonia and Thrace", "Central Macedonia", "Eastern Macedonia and Thrace"], "Epirus-Western Macedonia": ["Epirus and Western Macedonia", "Epirus", "Western Macedonia"],
           "Thessalia-Central Greece": ["Thessaly and Central Greece", "Thessaly", "Central Greece"], "Egean": ["Aegean", "North Aegean", "South Aegean"],
           "Peloponisos-W. Greece & Ionian": ["Peloponnese, Western Greece and the Ionian", "Peloponnese", "Western Greece", "Ionian Islands"]},
    # NO: as far as the drawn counties exist today (Counties_of_Norway). RS: Administrative_districts_of_Serbia, Syrmia (29 Dec 2026): in Serbian Srem
    "NO": {"Møre og Romsdal": ["More og Romsdal"], "Trøndelag": ["Trondelag"]}, "RS": {"Syrmia District": ["Srem"], "Central Banat District": ["Srednjobanatski"]},
    # IQ: Erbil_Governorate, Governorates_of_Iraq, ISO_3166-2:IQ (26 Dec 2026): IQ-SU, Sulaymaniyah Governorate. SA: Al-Jouf_Province, Riyadh_Province, Mecca_Province. RU: Kemerovo_Oblast, Primorsky_Krai, Chuvashia,
    # Saint_Petersburg
    "IQ": {"Erbil": ["Arbīl"], "Al-Sulaimaniyah": ["Sulaymaniyah"]}, "SA": {"Al Jawf": ["Al-Jouf", "Al-Jowf"], "Riyadh": ["ar-Riyāḍ"], "Makkah": ["Mecca"]},
    "RU": {"Saint Petersburg": ["St. Petersburg"], "Kemerovo Oblast": ["Kuzbass"], "Primorsky Krai": ["Primorye"], "Chuvashia": ["Chuvash Republic"], "Kaliningrad": ["Kaliningrad Oblast"], "North Ossetia–Alania": ["North Ossetia-Alania"]},
    "US": {"United States Virgin Islands": ["Virgin Islands", "U.S. Virgin Islands"]},
    "ID": {"Papua": ["Papua Selatan", "Papua Tengah", "Papua Pengunungan", "Papua Pegunungan", "Highland Papua"], "West Papua": ["Papua Barat Daya"]},
}
# {ISO2: {map region name: its ISO code}} where the likest name is another unit, or none is alike.
# ID: ISO lists the island groups too (Nusa Tenggara, Maluku, Papua), so both Nusa Tenggaras got the group's code, and "Maluku Utara" and
# "Papua Barat" the wrong province. KZ: "Almaty Region" got the city's code. MG: Toamasina is the capital of Atsinanana, Antsiranana of Diana
# (en.wikipedia.org/wiki/Toamasina, /Antsiranana). Every code read on en.wikipedia.org/wiki/ISO_3166-2:<country>, 2026-12-29, and in Debian's
# iso-codes 4.20.1. KP-04 is Chagang there: also Jagang-do (/Chagang_Province). TW: the Matsu Islands are Lienchiang County (/Matsu_Islands).
# KZ-61 is Turkistan, until 2018 South Kazakhstan.
CODES = {
    "ID": {"West Nusa Tenggara": "ID-NB", "East Nusa Tenggara": "ID-NT", "Maluku": "ID-MA", "North Maluku": "ID-MU", "Papua": "ID-PA", "West Papua": "ID-PB"},
    "KZ": {"Almaty Region with the city of Almaty": "KZ-19", "Jambyl Region": "KZ-31", "Kostanay Region": "KZ-39", "Mangystau Region": "KZ-47", "Karaganda Region": "KZ-35",
           "Kyzylorda Region": "KZ-43", "East Kazakhstan Region": "KZ-63", "Aktobe Region": "KZ-15", "South Kazakhstan Region": "KZ-61",
           "Akmola Region": "KZ-11", "North Kazakhstan Region": "KZ-59", "West Kazakhstan Region": "KZ-27"},
    "MG": {"Atsinanana": "MG-A"},
    "KP": {"South Pyongan": "KP-02", "North Pyongan": "KP-03", "Jagang": "KP-04", "South Hwanghae": "KP-05", "North Hwanghae with Kaesong": "KP-06", "Kangwon": "KP-07",
           "South Hamgyong": "KP-08", "North Hamgyong with Rason": "KP-09", "Ryanggang": "KP-10"},
    "UZ": {"Bukhara Region": "UZ-BU", "Fergana Region": "UZ-FA", "Jizzakh Region": "UZ-JI", "Republic of Karakalpakstan": "UZ-QR"},
    "OM": {"Muscat": "OM-MA", "Dhofar": "OM-ZU", "Az Zahirah with Al Buraymi": "OM-ZA"}, "KG": {"Issyk-Kul Region": "KG-Y", "Chuy with Bishkek": "KG-C"},
    "HU": {"Pest with Budapest": "HU-PE"}, "TM": {"Ahal with Ashgabat": "TM-A"}, "MM": {"Mandalay with Naypyidaw": "MM-04"}, "YE": {"Socotra": "YE-SU", "Sanaa City": "YE-SA"}, "PA": {"Comarca Emberá-Wounaan": "PA-EM"},
    "TT": {"Rio Claro-Mayaro": "TT-MRC", "Tunapuna-Piarco with Arima": "TT-TUP"}, "GR": {"Attica": "GR-I", "Crete": "GR-M"}, "TW": {"Matsu Islands": "TW-LIE"}, "TH": {"Bangkok": "TH-10"},
    "US": {"Commonwealth of the Northern Mariana Islands": "US-MP"}, "BE": {"Brussels Hoofdstedelijk": "BE-BRU", "Wallonne Gewest": "BE-WAL"},
    # the district's Serbian name on en.wikipedia.org/wiki/Administrative_districts_of_Serbia is the one of this code; Syrmia is Srem (/Syrmia)
    "RS": {"North Backa District": "RS-01", "Central Banat District": "RS-02", "North Banat District": "RS-03", "South Banat District": "RS-04", "West Backa District": "RS-05", "South Backa District": "RS-06",
           "Syrmia District": "RS-07", "Macva District": "RS-08", "Kolubara District": "RS-09", "Podunavlje District": "RS-10", "Branicevo District": "RS-11", "Sumadija District": "RS-12",
           "Pomoravlje District": "RS-13", "Bor District": "RS-14", "Zajecar District": "RS-15", "Zlatibor District": "RS-16", "Moravica District": "RS-17", "Raska District": "RS-18",
           "Rasina District": "RS-19", "Nisava District": "RS-20", "Toplica District": "RS-21", "Pirot District": "RS-22", "Jablanica District": "RS-23", "Pcinja District": "RS-24"},
    "CL": {"Región de Aysén del Gral.Ibañez del Campo": "CL-AI", "Región de Magallanes y Antártica Chilena": "CL-MA"},
    "NI": {"North Caribbean Coast Autonomous Region": "NI-AN", "South Atlantic Autonomous Region": "NI-AS"},
}


# display names repaired (truncated, misspelt or garbled in the boundary files)
RENAME = {
    "SC": {"Outer Isla": "Outer Islands", "La Digue a": "La Digue and Inner Islands", "La RiviÃ¨re": "La Rivière Anglaise",
           "La Rivière": "La Rivière Anglaise", "Roche CaÃ¯m": "Roche Caïman", "Roche Caiman": "Roche Caïman"},
    "ER": {"Northen Red Sea Region": "Northern Red Sea Region"},
    "BJ": {"Atlanique": "Atlantique", "Oueme": "Ouémé"},
    "ML": {"Koulikouro": "Koulikoro", "Segou": "Ségou"},
    "NE": {"Dossa": "Dosso", "Tillaberi": "Tillabéri"},
    "EG": {"Minya Governate": "Minya Governorate", "Luxor Governate": "Luxor Governorate"},
    "ET": {"SNNPR": "Southern Nations, Nationalities and Peoples (SNNPR)", "Hareri": "Harari"},
    "DZ": {"Ghardaia": "Ghardaïa", "Bejaia": "Béjaïa"},
    "NI": {"Jinotega (Departamento)": "Jinotega", "Matagalpa (Departemento)": "Matagalpa"},
    # a city or a unit that the source draws inside this region
    "HU": {"Pest": "Pest with Budapest"}, "KG": {"Chuy Region": "Chuy with Bishkek"}, "TM": {"Ahal": "Ahal with Ashgabat"}, "MM": {"Mandalay": "Mandalay with Naypyidaw"},
    "TT": {"Tunapuna-Piarco": "Tunapuna-Piarco with Arima"}, "KP": {"North Hwanghae": "North Hwanghae with Kaesong", "North Hamgyong": "North Hamgyong with Rason"},
    "OM": {"Az Zahirah": "Az Zahirah with Al Buraymi"},
    # a city and the region around it, of one name (fetch_world_boundaries.ONE_REGION)
    "KZ": dict.fromkeys(("Almaty", "Almaty Region"), "Almaty Region with the city of Almaty"),
    "UZ": dict.fromkeys(("Tashkent", "Tashkent Region"), "Tashkent Region with the city of Tashkent"),
    "HR": dict.fromkeys(("Zagreb", "City of Zagreb", "Zagreb County"), "Zagreb County with the city of Zagreb"),
    "PE": dict.fromkeys(("Lima", "Municipalidad Metropolitana de Lima"), "Lima Region with the city of Lima"),
    "UA": dict.fromkeys(("Kyiv", "Kyiv Oblast"), "Kyiv Oblast with the city of Kyiv"),
    "LA": dict.fromkeys(("Vientiane", "Vientiane Capital"), "Vientiane Province with the city of Vientiane"),
    "AR": dict.fromkeys(("Buenos Aires", "Ciudad Autónoma de Buenos Aires"), "Buenos Aires Province with the city of Buenos Aires"),
    "TW": {**dict.fromkeys(("Taipei", "New Taipei"), "New Taipei with the city of Taipei"),
           **dict.fromkeys(("Hsinchu", "Hsinchu City", "Hsinchu County"), "Hsinchu County with the city of Hsinchu"),
           **dict.fromkeys(("Chiayi", "Chiayi City", "Chiayi County"), "Chiayi County with the city of Chiayi")},
}
KIND = re.compile(r"^(Provincia de|Comarca) | Municipality$| with the city of .+$")     # what a unit is, written beside its name
# Sweden: Stockholms län is Stockholm. Chile: Región de Valparaíso is Valparaíso
# Czechia, Serbia, Russia: Plzeňský kraj Plzeňský, Borski okrug Borski, Tula Oblast Tula
KINDS = {"SE": re.compile(r"s? län( \[SE-\d\d\])?$"), "CL": re.compile(r"^Región del? "), "CZ": re.compile(r" kraj$|^Kraj "), "RS": re.compile(r" (District|okrug)$"),
         "RU": re.compile(r"^Republic of |, Respublika$|(?<!Autonomous)(?<!avtonomnaya) (Republic|Krai|kray|[Oo]blast'?)$")}
INVISIBLE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")   # zero-width, direction marks, word joiner, BOM


def norm(name):
    """Same as normRegion() in the browser: no accents, upper case, common suffixes removed."""
    n = unicodedata.normalize("NFKD", str(name)).encode("ascii", "ignore").decode().upper().strip()
    for s in SUFFIXES:
        if n.endswith(s):
            n = n[: -len(s)].strip()
    return n


def flat(name):
    return re.sub(r"[^A-Z]", "", norm(name))


def spellings(name):
    """The spellings one ISO name holds: "A / B", "A (B)" and "A, B" give A and B, each of three letters or more."""
    parts = [part.strip() for part in re.split(r"[/(),]", name)]
    return [part for part in parts if len(part) > 2 and part not in ("Région", "Région de")]


def unmangle(s):
    """'La RiviÃ¨re' (UTF-8 read as Latin-1) -> 'La Rivière'."""
    if "Ã" in s or "Â" in s:
        try:
            return s.encode("latin-1").decode("utf-8")
        except (UnicodeEncodeError, UnicodeDecodeError):
            return s
    return s


# ---- a label point well inside a polygon (simplified "pole of inaccessibility": grid search, then refine)
def _inside(x, y, rings):
    c = False
    for ring in rings:
        n = len(ring)
        for i in range(n):
            x1, y1 = ring[i]; x2, y2 = ring[i - 1]
            if (y1 > y) != (y2 > y) and x < (x2 - x1) * (y - y1) / (y2 - y1) + x1:
                c = not c
    return c


def _edge_dist(x, y, rings, kx):
    best = float("inf")
    for ring in rings:
        n = len(ring)
        for i in range(n):
            ax, ay = ring[i - 1]; bx, by = ring[i]
            ax, bx, px = ax * kx, bx * kx, x * kx
            dx, dy = bx - ax, by - ay
            t = 0 if dx == dy == 0 else max(0, min(1, ((px - ax) * dx + (y - ay) * dy) / (dx * dx + dy * dy)))
            d = (px - ax - t * dx) ** 2 + (y - ay - t * dy) ** 2
            best = min(best, d)
    return best ** 0.5


def label_point(polys):
    def area(ring):
        return abs(sum(ring[i - 1][0] * ring[i][1] - ring[i][0] * ring[i - 1][1] for i in range(len(ring)))) / 2
    rings = max(polys, key=lambda p: area(p[0]))
    outer = rings[0]
    xs = [p[0] for p in outer]; ys = [p[1] for p in outer]
    x0, x1, y0, y1 = min(xs), max(xs), min(ys), max(ys)
    kx = __import__("math").cos(__import__("math").radians((y0 + y1) / 2))
    best, bd = ((x0 + x1) / 2, (y0 + y1) / 2), -1
    span_x, span_y = x1 - x0, y1 - y0
    cx, cy = best
    for step in range(3):
        n = 24
        sx, sy = span_x / n, span_y / n
        for i in range(n + 1):
            for j in range(n + 1):
                x, y = cx - span_x / 2 + i * sx, cy - span_y / 2 + j * sy
                if _inside(x, y, rings):
                    d = _edge_dist(x, y, rings, kx)
                    if d > bd:
                        best, bd = (x, y), d
        cx, cy = best
        span_x, span_y = span_x / 4, span_y / 4
    return [round(best[0], 3), round(best[1], 3)]


def iso_entries(cc, all_iso):
    return [r for r in all_iso if r["code"].split("-")[0] == cc]


def match_iso(name, cands):
    """The ISO entry for a map region name (exact, split 'A/B', truncated prefix, close spelling)."""
    f = flat(name)
    by_flat = {}
    for r in cands:
        by_flat.setdefault(flat(r["name"]), []).append(r)
    out = list(by_flat.get(f, []))
    if not out and "/" in name:
        for part in name.split("/"):
            out += by_flat.get(flat(part), [])
    if not out and len(f) >= 6:   # truncated names (Seychelles: 'Anse Aux P')
        pre = [r for k, rs in by_flat.items() if k.startswith(f) for r in rs]
        if len(pre) == 1:
            out = pre
    if not out:
        close = difflib.get_close_matches(f, list(by_flat), n=1, cutoff=0.84)
        if close:
            out = by_flat[close[0]]
    return out


def iso_of(name, cc, country, iso):
    """The ISO entries of a map region: as CODES says, else the likest name, else the likest without the word for its kind."""
    said = [r for r in iso if r["code"] == CODES.get(cc, {}).get(name)]
    if said or flat(name) == flat(country):      # a region named like its country is not a cut-off name: Monaco is not "Monaco-Ville"
        return said or [r for r in iso if flat(r["name"]) == flat(name)]
    top = [r for r in iso if not r.get("parent")]
    return next((hits for n in (name, KINDS.get(cc, KIND).sub("", name)) for part in (top, iso) if (hits := match_iso(n, part))), [])


def own_keys(cc, regions):
    """The regions, each with its label. Seychelles has two districts called Grand Anse, one on Mahé and one on Praslin (north of
    4.5° S): each is kept under its full name, so the plain name, which can mean either, leads to neither."""
    for reg in regions.values():
        if "label" not in reg:
            reg["label"] = label_point(reg["polys"])
        if cc == "SC" and flat(reg["name"]) == "GRANDANSE":
            reg["name"] = "Grand Anse Praslin" if reg["label"][1] > -4.5 else "Grand Anse Mahé"
    return {norm(reg["name"]) if cc == "SC" and flat(reg["name"]).startswith("GRANDANSE") else key: reg for key, reg in regions.items()}


def process(path, all_iso):
    d = json.load(open(path, encoding="utf-8"))
    cc = d["iso2"]
    iso = iso_entries(cc, all_iso)
    top = [r for r in iso if not r.get("parent")]
    extra = {flat(k): v for k, v in EXTRA.get(cc, {}).items()}
    code_to_key = {}
    renames = RENAME.get(cc, {})
    d["regions"] = own_keys(cc, d["regions"])
    for key, reg in d["regions"].items():
        nm = INVISIBLE.sub("", reg["name"]).strip()
        nm = renames.get(nm, nm)
        nm = unmangle(nm)
        nm = renames.get(nm, nm)
        hits = iso_of(nm, cc, d["country"], iso)
        # repair truncated / garbled names with the ISO name
        if hits and len(hits) == 1 and (len(nm) <= 10 and flat(hits[0]["name"]).startswith(flat(nm)) and flat(hits[0]["name"]) != flat(nm)):
            nm = hits[0]["name"]
        reg["name"] = nm = re.sub(r" \[SE-\d\d\]$", "", nm)       # Örebro län, not "Örebro län [SE-18]"
        al = {norm(nm), norm(KINDS.get(cc, KIND).sub("", nm))}
        for part in nm.split("/"):
            al.add(norm(part))
        for h in hits:
            al.add(norm(h["name"])); code_to_key[h["code"]] = key
            al.update(norm(alt) for alt in spellings(h["name"]))
        for a in extra.get(flat(nm), []) + extra.get(flat(key), []):
            al.add(norm(a))
        if cc in KINDS:
            al |= {norm(KINDS[cc].sub("", n)) for n in (*(h["name"] for h in hits), *extra.get(flat(nm), []), *extra.get(flat(key), []))}
        reg["iso"] = sorted({h["code"] for h in hits})
        reg["aliases"] = sorted(a for a in al if a and a != key)
    # sub-units (ISO entries with a parent) count as their parent's region
    for r in iso:
        p = r.get("parent")
        if not p:
            continue
        pk = code_to_key.get(f"{cc}-{p}") or code_to_key.get(p)
        if pk:
            reg = d["regions"][pk]
            a = norm(r["name"])
            if a != pk and a not in reg["aliases"]:
                reg["aliases"].append(a)
            code_to_key.setdefault(r["code"], pk)
    # report: ISO top-level subdivisions that no map region covers (by code or alias)
    covered = set()
    for key, reg in d["regions"].items():
        covered |= {key, *reg["aliases"]}
    missing = [r["name"] for r in top if r["code"] not in code_to_key and norm(r["name"]) not in covered]
    # the same alias must not point to two regions
    seen, clash = {}, []
    for key, reg in d["regions"].items():
        for a in [key, *reg["aliases"]]:
            if a in seen and seen[a] != key:
                clash.append(a)
            seen.setdefault(a, key)
    for key, reg in d["regions"].items():   # drop clashing aliases (keep each region's own key)
        reg["aliases"] = sorted(a for a in reg["aliases"] if a not in clash)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(d, fh, separators=(",", ":"), ensure_ascii=False)
    return cc, len(d["regions"]), len(top), missing, sorted(set(clash))


def record_rebuilt(names, tool="region_aliases"):
    """After rewriting: the SHA-256 of each map (file names in D) into the platform's local record (.local_fingerprints,
    deploy/stale_files.py), so the daily code check accepts them, and into the audit log. Only when D is the platform's
    own static/data/adm1. Returns the number of files newly recorded."""
    import importlib.util
    platform = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    spec = importlib.util.spec_from_file_location("lg_stale_files_maps", os.path.join(platform, "deploy", "stale_files.py"))
    sf = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sf)
    return sf.record_tool_run(platform, D, names, tool)


if __name__ == "__main__":
    all_iso = json.load(open(ISO_FILE, encoding="utf-8"))["3166-2"]
    want = {a.upper() for a in sys.argv[1:]}
    written = []
    try:
        for f in sorted(os.listdir(D)):
            if not f.endswith(".json") or f == "index.json" or (want and f[:2] not in want):
                continue
            cc, n, ntop, missing, clash = process(os.path.join(D, f), all_iso)
            written.append(f)
            print(f"{cc}: {n} regions on the map, {ntop} ISO top-level; not covered: {', '.join(missing) or '-'}"
                  + (f"; ambiguous aliases dropped: {', '.join(clash)}" if clash else ""))
    finally:
        record_rebuilt(written)          # what was rewritten is recorded, even when a later map stopped the run
