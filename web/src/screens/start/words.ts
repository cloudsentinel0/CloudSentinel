import type { Profile } from "../../api/queries";

export const HOW: Record<Profile["kind"], string> = {
  login: "aws login",
  sso: "Identity Center",
  keys: "Access keys",
  role: "Takes a role",
  process: "Another program",
  environment: "From the terminal",
};

const PLACES: Record<string, string> = {
  "us-east-1": "N. Virginia",
  "us-east-2": "Ohio",
  "us-west-1": "N. California",
  "us-west-2": "Oregon",
  "ca-central-1": "Canada",
  "ca-west-1": "Calgary",
  "mx-central-1": "Mexico",
  "sa-east-1": "São Paulo",
  "eu-central-1": "Frankfurt",
  "eu-central-2": "Zurich",
  "eu-west-1": "Ireland",
  "eu-west-2": "London",
  "eu-west-3": "Paris",
  "eu-north-1": "Stockholm",
  "eu-south-1": "Milan",
  "eu-south-2": "Spain",
  "ap-south-1": "Mumbai",
  "ap-south-2": "Hyderabad",
  "ap-east-1": "Hong Kong",
  "ap-northeast-1": "Tokyo",
  "ap-northeast-2": "Seoul",
  "ap-northeast-3": "Osaka",
  "ap-southeast-1": "Singapore",
  "ap-southeast-2": "Sydney",
  "ap-southeast-3": "Jakarta",
  "ap-southeast-4": "Melbourne",
  "me-south-1": "Bahrain",
  "me-central-1": "UAE",
  "il-central-1": "Tel Aviv",
  "af-south-1": "Cape Town",
};

/** AWS adds regions faster than we do. One we don't know goes by its code. */
export const place = (region: string) => (PLACES[region] ? `${region}, ${PLACES[region]}` : region);

export const isRegion = (text: string) => /^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$/.test(text);

/** 111122223333 is hard to compare with what stands in the AWS console. */
export const spaced = (account: string) => account.replace(/^(\d{4})(\d{4})(\d{4})$/, "$1 $2 $3");
