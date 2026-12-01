/* Do not modify this file. Changes will be overwritten.                      */
/* Generated automatically by the ASN.1 to Wireshark dissector compiler       */
/* packet-p22.c                                                               */
/* asn2wrs.py -b -q -L -p p22 -c ./p22.cnf -s ./packet-p22-template -D . -O ../.. IPMSInformationObjects.asn IPMSHeadingExtensions.asn IPMSExtendedBodyPartTypes2.asn IPMSFileTransferBodyPartType.asn IPMSExtendedVoiceBodyPartType.asn IPMSForwardedContentBodyPartType.asn IPMSMessageStoreAttributes.asn IPMSSecurityExtensions.asn IPMSObjectIdentifiers.asn IPMSUpperBounds.asn */

/* packet-p22.c
 * Routines for X.420 (X.400 Message Transfer)  packet dissection
 * Graeme Lunt 2005
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#include <epan/packet.h>
#include <epan/oids.h>
#include <epan/asn1.h>
#include <epan/proto_data.h>
#include <epan/exceptions.h>
#include <epan/expert.h>
#include <wsutil/array.h>

#include "packet-ber.h"
#include "packet-acse.h"
#include "packet-ros.h"

#include "packet-x509af.h"
#include "packet-x509ce.h"
#include "packet-ftam.h"
#include "packet-p1.h"
#include "packet-p7.h"

#include "packet-p22.h"

void proto_reg_handoff_p22(void);
void proto_register_p22(void);

/* Initialize the protocol and registered fields */
static int proto_p22;

static const value_string charsetreg_vals [] = {
  { 1, "C0: (ISO/IEC 6429)"},
  { 6, "G0: ASCII (ISO/IEC 646)"},
  { 77, "C1: (ISO/IEC 6429)"},
  { 100, "Gn: Latin Alphabet No.1, Western European Supplementary Set (GR area of ISO-8859-1)"},
  { 101, "Gn: Latin Alphabet No.2, Central EuropeanSupplementary Set (GR area of ISO-8859-2)"},
  { 104, "C0: (ISO/IEC 4873)"},
  { 105, "C1: (ISO/IEC 4873)"},
  { 106, "C0: Teletex (CCITT T.61)"},
  { 107, "C1: Teletex (CCITT T.61)"},
  { 109, "Gn: Latin Alphabet No.3, Southern European Supplementary Set (GR area of ISO-8859-3)"},
  { 110, "Gn: Latin Alphabet No.4, Baltic Supplementary Set (GR area of ISO-8859-4)"},
  { 126, "Gn: Greek Supplementary Set (GR area of ISO-8859-7)"},
  { 127, "Gn: Arabic Supplementary Set (GR area of ISO-8859-6)"},
  { 138, "Gn: Hebrew Supplementary Set (GR area of ISO-8859-8)"},
  { 144, "Gn: Cyrillic Supplementary Set (GR area of ISO-8859-5)"},
  { 148, "Gn: Latin Alphabet No.5, Cyrillic Supplementary Set (GR area of ISO-8859-9)"},
  { 154, "Gn: Supplementary Set for Latin Alphabets No.1 or No.5, and No.2"},
  { 157, "Gn: Latin Alphabet No.6, Arabic Supplementary Set (GR area of ISO-8859-10)"},
  { 158, "Gn: Supplementary Set for Sami (Lappish) to complement Latin Alphabet No.6 (from Annex A  of ISO-8859-10)"},
  { 166, "Gn: Thai Supplementary Set (GR area of ISO-8859-11)"},
  { 179, "Gn: Latin Alphabet No.7, Baltic Rim Supplementary Set (GR area of ISO-8859-13)"},
  { 182, "Gn: Welsh Variant of Latin Alphabet No.1, Supplementary Set (GR area of ISO-8859-1)"},
  { 197, "Gn: Supplementary Set for Sami to complement Latin Alphabet No.6 (from Annex A  of ISO-8859-10)"},
  { 199, "Gn: Latin Alphabet No.8, Celtic Supplementary Set (GR area of ISO-8859-14)"},
  { 203, "Gn: Latin Alphabet No.9, European Rim Supplementary Set (GR area of ISO-8859-15)"},
  { 0, NULL}
};

/* Maximum nesting of an IPM inside an IPM (through a message body part) */
#define P22_MAX_IPM_NESTING 8
/* Dissection depth added by the generated code around dissect_p22_IPM */
#define P22_IPM_DEPTH_STEP 6

static expert_field ei_p22_ipm_too_deep;

#define id_ipms                        "2.6.1"
#define id_mod                         id_ipms".0"
#define id_ot                          id_ipms".1"
#define id_pt                          id_ipms".2"
#define id_et                          id_ipms".4"
#define id_hex                         id_ipms".5"
#define id_sat                         id_ipms".6"
#define id_hat                         id_ipms".7"
#define id_bat                         id_ipms".8"
#define id_nat                         id_ipms".9"
#define id_mct                         id_ipms".10"
#define id_ep                          id_ipms".11"
#define id_eit                         id_ipms".12"
#define id_cat                         id_ipms".13"
#define id_mr                          id_ipms".14"
#define id_aa                          id_ipms".15"
#define id_aae                         id_ipms".16"
#define id_mst                         id_ipms".17"
#define id_sec                         id_ipms".18"
#define id_on                          id_ipms".19"
#define id_rex                         id_ipms".20"
#define id_mod_object_identifiers      id_mod".0"
#define id_mod_functional_objects      id_mod".1"
#define id_mod_information_objects     id_mod".2"
#define id_mod_abstract_service        id_mod".3"
#define id_mod_heading_extensions      id_mod".6"
#define id_mod_extended_body_part_types id_mod".7"
#define id_mod_message_store_attributes id_mod".8"
#define id_mod_file_transfer_body_part_type id_mod".9"
#define id_mod_upper_bounds            id_mod".10"
#define id_mod_extended_voice_body_part_type id_mod".11"
#define id_mod_forwarded_report_body_part_type id_mod".12"
#define id_mod_auto_actions            id_mod".13"
#define id_mod_ipm_security_extensions id_mod".14"
#define id_mod_forwarded_content_body_part_type id_mod".15"
#define id_mod_pkcs7_body_part_type    id_mod".16"
#define id_ot_ipms_user                id_ot".1"
#define id_ot_ipms                     id_ot".2"
#define id_pt_origination              id_pt".0"
#define id_pt_reception                id_pt".1"
#define id_pt_management               id_pt".2"
#define id_et_ia5_text                 id_et".0"
#define id_et_g3_facsimile             id_et".2"
#define id_et_g4_class1                id_et".3"
#define id_et_teletex                  id_et".4"
#define id_et_videotex                 id_et".5"
#define id_et_encrypted                id_et".6"
#define id_et_message                  id_et".7"
#define id_et_mixed_mode               id_et".8"
#define id_et_bilaterally_defined      id_et".9"
#define id_et_nationally_defined       id_et".10"
#define id_et_general_text             id_et".11"
#define id_et_file_transfer            id_et".12"
#define id_et_report                   id_et".14"
#define id_et_notification             id_et".15"
#define id_et_voice                    id_et".16"
#define id_et_content                  id_et".17"
#define id_et_pkcs7                    id_et".18"
#define id_hex_incomplete_copy         id_hex".0"
#define id_hex_languages               id_hex".1"
#define id_hex_auto_submitted          id_hex".2"
#define id_hex_body_part_signatures    id_hex".3"
#define id_hex_ipm_security_label      id_hex".4"
#define id_hex_authorization_time      id_hex".5"
#define id_hex_circulation_list_recipients id_hex".6"
#define id_hex_distribution_codes      id_hex".7"
#define id_hex_extended_subject        id_hex".8"
#define id_hex_information_category    id_hex".9"
#define id_hex_manual_handling_instructions id_hex".10"
#define id_hex_originators_reference   id_hex".11"
#define id_hex_precedence_policy_id    id_hex".12"
#define id_sat_ipm_entry_type          id_sat".0"
#define id_sat_ipm_synopsis            id_sat".1"
#define id_sat_body_parts_summary      id_sat".2"
#define id_sat_ipm_auto_discarded      id_sat".3"
#define id_hat_heading                 id_hat".0"
#define id_hat_this_ipm                id_hat".1"
#define id_hat_originator              id_hat".2"
#define id_hat_replied_to_IPM          id_hat".3"
#define id_hat_subject                 id_hat".4"
#define id_hat_expiry_time             id_hat".5"
#define id_hat_reply_time              id_hat".6"
#define id_hat_importance              id_hat".7"
#define id_hat_sensitivity             id_hat".8"
#define id_hat_auto_forwarded          id_hat".9"
#define id_hat_authorizing_users       id_hat".10"
#define id_hat_primary_recipients      id_hat".11"
#define id_hat_copy_recipients         id_hat".12"
#define id_hat_blind_copy_recipients   id_hat".13"
#define id_hat_obsoleted_IPMs          id_hat".14"
#define id_hat_related_IPMs            id_hat".15"
#define id_hat_reply_recipients        id_hat".16"
#define id_hat_incomplete_copy         id_hat".17"
#define id_hat_languages               id_hat".18"
#define id_hat_rn_requestors           id_hat".19"
#define id_hat_nrn_requestors          id_hat".20"
#define id_hat_reply_requestors        id_hat".21"
#define id_hat_auto_submitted          id_hat".22"
#define id_hat_body_part_signatures    id_hat".23"
#define id_hat_ipm_security_label      id_hat".24"
#define id_hat_body_part_security_label id_hat".25"
#define id_hat_body_part_encryption_token id_hat".26"
#define id_hat_authorization_time      id_hat".27"
#define id_hat_circulation_list_recipients id_hat".28"
#define id_hat_distribution_codes      id_hat".29"
#define id_hat_extended_subject        id_hat".30"
#define id_hat_information_category    id_hat".31"
#define id_hat_manual_handling_instructions id_hat".32"
#define id_hat_originators_reference   id_hat".33"
#define id_hat_precedence_policy_id    id_hat".34"
#define id_hat_forwarded_content_token id_hat".35"
#define id_hat_forwarding_token        id_hat".36"
#define id_hat_precedence              id_hat".37"
#define id_hat_body_part_signature_verification_status id_hat".38"
#define id_bat_body                    id_bat".0"
#define id_bat_ia5_text_body_parts     id_bat".1"
#define id_bat_g3_facsimile_body_parts id_bat".3"
#define id_bat_g4_class1_body_parts    id_bat".4"
#define id_bat_teletex_body_parts      id_bat".5"
#define id_bat_videotex_body_parts     id_bat".6"
#define id_bat_encrypted_body_parts    id_bat".7"
#define id_bat_message_body_parts      id_bat".8"
#define id_bat_mixed_mode_body_parts   id_bat".9"
#define id_bat_bilaterally_defined_body_parts id_bat".10"
#define id_bat_nationally_defined_body_parts id_bat".11"
#define id_bat_extended_body_part_types id_bat".12"
#define id_bat_ia5_text_parameters     id_bat".13"
#define id_bat_g3_facsimile_parameters id_bat".15"
#define id_bat_teletex_parameters      id_bat".16"
#define id_bat_videotex_parameters     id_bat".17"
#define id_bat_encrypted_parameters    id_bat".18"
#define id_bat_message_parameters      id_bat".19"
#define id_bat_ia5_text_data           id_bat".20"
#define id_bat_g3_facsimile_data       id_bat".22"
#define id_bat_teletex_data            id_bat".23"
#define id_bat_videotex_data           id_bat".24"
#define id_bat_encrypted_data          id_bat".25"
#define id_bat_message_data            id_bat".26"
#define id_nat_subject_ipm             id_nat".0"
#define id_nat_ipn_originator          id_nat".1"
#define id_nat_ipm_intended_recipient  id_nat".2"
#define id_nat_conversion_eits         id_nat".3"
#define id_nat_non_receipt_reason      id_nat".4"
#define id_nat_discard_reason          id_nat".5"
#define id_nat_auto_forward_comment    id_nat".6"
#define id_nat_returned_ipm            id_nat".7"
#define id_nat_receipt_time            id_nat".8"
#define id_nat_acknowledgment_mode     id_nat".9"
#define id_nat_suppl_receipt_info      id_nat".10"
#define id_nat_notification_extensions id_nat".11"
#define id_nat_nrn_extensions          id_nat".12"
#define id_nat_rn_extensions           id_nat".13"
#define id_nat_other_notification_type_fields id_nat".14"
#define id_cat_correlated_delivered_ipns id_cat".0"
#define id_cat_correlated_delivered_replies id_cat".1"
#define id_cat_delivered_ipn_summary   id_cat".2"
#define id_cat_delivered_replies_summary id_cat".3"
#define id_cat_forwarded_ipms          id_cat".4"
#define id_cat_forwarding_ipms         id_cat".5"
#define id_cat_ipm_recipients          id_cat".6"
#define id_cat_obsoleted_ipms          id_cat".7"
#define id_cat_obsoleting_ipms         id_cat".8"
#define id_cat_related_ipms            id_cat".9"
#define id_cat_relating_ipms           id_cat".10"
#define id_cat_replied_to_ipm          id_cat".11"
#define id_cat_replying_ipms           id_cat".12"
#define id_cat_revised_reply_time      id_cat".13"
#define id_cat_submitted_ipn_status    id_cat".14"
#define id_cat_submitted_ipns          id_cat".15"
#define id_cat_submitted_reply_status  id_cat".16"
#define id_cat_subject_ipm             id_cat".17"
#define id_cat_recipient_category      id_cat".18"
#define id_mct_p2_1984                 id_mct".0"
#define id_mct_p2_1988                 id_mct".1"
#define id_ep_ia5_text                 id_ep".0"
#define id_ep_g3_facsimile             id_ep".2"
#define id_ep_teletex                  id_ep".4"
#define id_ep_videotex                 id_ep".5"
#define id_ep_encrypted                id_ep".6"
#define id_ep_message                  id_ep".7"
#define id_ep_general_text             id_ep".11"
#define id_ep_file_transfer            id_ep".12"
#define id_ep_notification             id_ep".15"
#define id_ep_voice                    id_ep".16"
#define id_ep_content                  id_ep".17"
#define id_eit_file_transfer           id_eit".0"
#define id_eit_voice                   id_eit".1"
#define id_voice_11khz_sample          id_eit_voice".0"
#define id_voice_22khz_sample          id_eit_voice".1"
#define id_voice_cd_quality            id_eit_voice".2"
#define id_voice_g711_mu_law           id_eit_voice".3"
#define id_voice_g726_32k_adpcm        id_eit_voice".4"
#define id_voice_g728_16k_ld_celp      id_eit_voice".5"
#define id_mr_ipm_identifier           id_mr".0"
#define id_mr_or_descriptor            id_mr".1"
#define id_mr_or_descriptor_elements   id_mr".2"
#define id_mr_or_descriptor_substring_elements id_mr".3"
#define id_mr_recipient_specifier      id_mr".4"
#define id_mr_recipient_specifier_elements id_mr".5"
#define id_mr_recipient_specifier_substring_elements id_mr".6"
#define id_mr_ipm_location             id_mr".7"
#define id_mr_or_descriptor_single_element id_mr".8"
#define id_mr_recipient_specifier_single_element id_mr".9"
#define id_mr_circulation_member       id_mr".10"
#define id_mr_circulation_member_elements id_mr".11"
#define id_mr_circulation_member_substring_elements id_mr".12"
#define id_mr_circulation_member_single_element id_mr".13"
#define id_mr_circulation_member_checkmark id_mr".14"
#define id_mr_distribution_code        id_mr".15"
#define id_mr_information_category     id_mr".16"
#define id_aa_ipm_auto_acknowledgement id_aa".0"
#define id_aa_ipm_auto_correlate       id_aa".1"
#define id_aa_ipm_auto_discard         id_aa".2"
#define id_aa_ipm_auto_advise          id_aa".3"
#define id_aae_auto_discard_error      id_aae".0"
#define id_aae_auto_forwarding_loop    id_aae".1"
#define id_aae_duplicate_ipn           id_aae".2"
#define id_mst_invalid_assembly_instructions id_mst".0"
#define id_mst_invalid_ipn             id_mst".1"
#define id_mst_assembly_instructions   id_mst".2"
#define id_mst_suspend_auto_acknowledgement id_mst".3"
#define id_mst_prevent_nrn_generation  id_mst".4"
#define id_mst_originator_body_part_encryption_token id_mst".5"
#define id_mst_originator_forwarded_content_token id_mst".6"
#define id_mst_assembly_capability     id_mst".7"
#define id_sec_ipm_security_request    id_sec".0"
#define id_sec_security_common_fields  id_sec".1"
#define id_on_absence_advice           id_on".0"
#define id_on_change_of_address_advice id_on".1"
#define id_rex_circulation_list_indicator id_rex".0"
#define id_rex_precedence              id_rex".1"
#define ub_alpha_code_length           16
#define ub_auto_forward_comment        256
#define ub_circulation_list_members    256
#define ub_distribution_codes          16
#define ub_extended_subject_length     256
#define ub_free_form_name              64
#define ub_information_categories      16
#define ub_information_category_length 64
#define ub_ipm_identifier_suffix       2
#define ub_local_ipm_identifier        64
#define ub_manual_handling_instruction_length 128
#define ub_manual_handling_instructions 16
#define ub_originators_reference_length 64
#define ub_precedence                  127
#define ub_subject_field               128
#define ub_telephone_number            32

static int hf_p22_InformationObject_PDU;          /* InformationObject */
static int hf_p22_Heading_PDU;                    /* Heading */
static int hf_p22_ORDescriptor_PDU;               /* ORDescriptor */
static int hf_p22_ThisIPMField_PDU;               /* ThisIPMField */
static int hf_p22_OriginatorField_PDU;            /* OriginatorField */
static int hf_p22_AuthorizingUsersSubfield_PDU;   /* AuthorizingUsersSubfield */
static int hf_p22_PrimaryRecipientsSubfield_PDU;  /* PrimaryRecipientsSubfield */
static int hf_p22_CopyRecipientsSubfield_PDU;     /* CopyRecipientsSubfield */
static int hf_p22_BlindCopyRecipientsSubfield_PDU;  /* BlindCopyRecipientsSubfield */
static int hf_p22_RepliedToIPMField_PDU;          /* RepliedToIPMField */
static int hf_p22_ObsoletedIPMsSubfield_PDU;      /* ObsoletedIPMsSubfield */
static int hf_p22_RelatedIPMsSubfield_PDU;        /* RelatedIPMsSubfield */
static int hf_p22_SubjectField_PDU;               /* SubjectField */
static int hf_p22_ExpiryTimeField_PDU;            /* ExpiryTimeField */
static int hf_p22_ReplyTimeField_PDU;             /* ReplyTimeField */
static int hf_p22_ReplyRecipientsSubfield_PDU;    /* ReplyRecipientsSubfield */
static int hf_p22_ImportanceField_PDU;            /* ImportanceField */
static int hf_p22_SensitivityField_PDU;           /* SensitivityField */
static int hf_p22_AutoForwardedField_PDU;         /* AutoForwardedField */
static int hf_p22_Body_PDU;                       /* Body */
static int hf_p22_IA5TextParameters_PDU;          /* IA5TextParameters */
static int hf_p22_IA5TextData_PDU;                /* IA5TextData */
static int hf_p22_G3FacsimileParameters_PDU;      /* G3FacsimileParameters */
static int hf_p22_G3FacsimileData_PDU;            /* G3FacsimileData */
static int hf_p22_G4Class1BodyPart_PDU;           /* G4Class1BodyPart */
static int hf_p22_MixedModeBodyPart_PDU;          /* MixedModeBodyPart */
static int hf_p22_TeletexParameters_PDU;          /* TeletexParameters */
static int hf_p22_TeletexData_PDU;                /* TeletexData */
static int hf_p22_VideotexParameters_PDU;         /* VideotexParameters */
static int hf_p22_VideotexData_PDU;               /* VideotexData */
static int hf_p22_EncryptedParameters_PDU;        /* EncryptedParameters */
static int hf_p22_EncryptedData_PDU;              /* EncryptedData */
static int hf_p22_MessageParameters_PDU;          /* MessageParameters */
static int hf_p22_MessageData_PDU;                /* MessageData */
static int hf_p22_BilaterallyDefinedBodyPart_PDU;  /* BilaterallyDefinedBodyPart */
static int hf_p22_IPN_PDU;                        /* IPN */
static int hf_p22_AbsenceAdvice_PDU;              /* AbsenceAdvice */
static int hf_p22_ChangeOfAddressAdvice_PDU;      /* ChangeOfAddressAdvice */
static int hf_p22_IPMAssemblyInstructions_PDU;    /* IPMAssemblyInstructions */
static int hf_p22_IncompleteCopy_PDU;             /* IncompleteCopy */
static int hf_p22_Languages_PDU;                  /* Languages */
static int hf_p22_Language_PDU;                   /* Language */
static int hf_p22_AutoSubmitted_PDU;              /* AutoSubmitted */
static int hf_p22_BodyPartSignatures_PDU;         /* BodyPartSignatures */
static int hf_p22_IPMSecurityLabel_PDU;           /* IPMSecurityLabel */
static int hf_p22_BodyPartSecurityLabel_PDU;      /* BodyPartSecurityLabel */
static int hf_p22_AuthorizationTime_PDU;          /* AuthorizationTime */
static int hf_p22_CirculationList_PDU;            /* CirculationList */
static int hf_p22_CirculationMember_PDU;          /* CirculationMember */
static int hf_p22_CirculationListIndicator_PDU;   /* CirculationListIndicator */
static int hf_p22_DistributionCodes_PDU;          /* DistributionCodes */
static int hf_p22_DistributionCode_PDU;           /* DistributionCode */
static int hf_p22_ExtendedSubject_PDU;            /* ExtendedSubject */
static int hf_p22_InformationCategories_PDU;      /* InformationCategories */
static int hf_p22_InformationCategory_PDU;        /* InformationCategory */
static int hf_p22_ManualHandlingInstructions_PDU;  /* ManualHandlingInstructions */
static int hf_p22_ManualHandlingInstruction_PDU;  /* ManualHandlingInstruction */
static int hf_p22_OriginatorsReference_PDU;       /* OriginatorsReference */
static int hf_p22_PrecedencePolicyIdentifier_PDU;  /* PrecedencePolicyIdentifier */
static int hf_p22_Precedence_PDU;                 /* Precedence */
static int hf_p22_GeneralTextParameters_PDU;      /* GeneralTextParameters */
static int hf_p22_GeneralTextData_PDU;            /* GeneralTextData */
static int hf_p22_FileTransferParameters_PDU;     /* FileTransferParameters */
static int hf_p22_FileTransferData_PDU;           /* FileTransferData */
static int hf_p22_VoiceParameters_PDU;            /* VoiceParameters */
static int hf_p22_VoiceData_PDU;                  /* VoiceData */
static int hf_p22_ForwardedContentParameters_PDU;  /* ForwardedContentParameters */
static int hf_p22_IPMEntryType_PDU;               /* IPMEntryType */
static int hf_p22_IPMSynopsis_PDU;                /* IPMSynopsis */
static int hf_p22_BodyPartDescriptor_PDU;         /* BodyPartDescriptor */
static int hf_p22_BodyPartSignatureVerification_PDU;  /* BodyPartSignatureVerification */
static int hf_p22_IPMLocation_PDU;                /* IPMLocation */
static int hf_p22_DeliveredReplyStatus_PDU;       /* DeliveredReplyStatus */
static int hf_p22_CorrelatedDeliveredReplies_PDU;  /* CorrelatedDeliveredReplies */
static int hf_p22_DeliveredIPNStatus_PDU;         /* DeliveredIPNStatus */
static int hf_p22_CorrelatedDeliveredIPNs_PDU;    /* CorrelatedDeliveredIPNs */
static int hf_p22_SubmittedReplyStatus_PDU;       /* SubmittedReplyStatus */
static int hf_p22_SubmittedIPNStatus_PDU;         /* SubmittedIPNStatus */
static int hf_p22_RecipientCategory_PDU;          /* RecipientCategory */
static int hf_p22_RecipientSecurityRequest_PDU;   /* RecipientSecurityRequest */
static int hf_p22_IpnSecurityResponse_PDU;        /* IpnSecurityResponse */
static int hf_p22_BodyPartTokens_PDU;             /* BodyPartTokens */
static int hf_p22_ForwardedContentToken_PDU;      /* ForwardedContentToken */
static int hf_p22_ipm;                            /* IPM */
static int hf_p22_ipn;                            /* IPN */
static int hf_p22_heading;                        /* Heading */
static int hf_p22_body;                           /* Body */
static int hf_p22_type;                           /* T_type */
static int hf_p22_value;                          /* T_value */
static int hf_p22_this_IPM;                       /* ThisIPMField */
static int hf_p22_originator;                     /* OriginatorField */
static int hf_p22_authorizing_users;              /* AuthorizingUsersField */
static int hf_p22_primary_recipients;             /* PrimaryRecipientsField */
static int hf_p22_copy_recipients;                /* CopyRecipientsField */
static int hf_p22_blind_copy_recipients;          /* BlindCopyRecipientsField */
static int hf_p22_replied_to_IPM;                 /* RepliedToIPMField */
static int hf_p22_obsoleted_IPMs;                 /* ObsoletedIPMsField */
static int hf_p22_related_IPMs;                   /* RelatedIPMsField */
static int hf_p22_subject;                        /* SubjectField */
static int hf_p22_expiry_time;                    /* ExpiryTimeField */
static int hf_p22_reply_time;                     /* ReplyTimeField */
static int hf_p22_reply_recipients;               /* ReplyRecipientsField */
static int hf_p22_importance;                     /* ImportanceField */
static int hf_p22_sensitivity;                    /* SensitivityField */
static int hf_p22_auto_forwarded;                 /* AutoForwardedField */
static int hf_p22_extensions;                     /* ExtensionsField */
static int hf_p22_user;                           /* ORName */
static int hf_p22_user_relative_identifier;       /* LocalIPMIdentifier */
static int hf_p22_recipient;                      /* ORDescriptor */
static int hf_p22_notification_requests;          /* NotificationRequests */
static int hf_p22_reply_requested;                /* BOOLEAN */
static int hf_p22_recipient_extensions;           /* RecipientExtensionsField */
static int hf_p22_formal_name;                    /* ORName */
static int hf_p22_free_form_name;                 /* FreeFormName */
static int hf_p22_telephone_number;               /* TelephoneNumber */
static int hf_p22_RecipientExtensionsField_item;  /* IPMSExtension */
static int hf_p22_AuthorizingUsersField_item;     /* AuthorizingUsersSubfield */
static int hf_p22_PrimaryRecipientsField_item;    /* PrimaryRecipientsSubfield */
static int hf_p22_CopyRecipientsField_item;       /* CopyRecipientsSubfield */
static int hf_p22_BlindCopyRecipientsField_item;  /* BlindCopyRecipientsSubfield */
static int hf_p22_ObsoletedIPMsField_item;        /* ObsoletedIPMsSubfield */
static int hf_p22_RelatedIPMsField_item;          /* RelatedIPMsSubfield */
static int hf_p22_ReplyRecipientsField_item;      /* ReplyRecipientsSubfield */
static int hf_p22_ExtensionsField_item;           /* IPMSExtension */
static int hf_p22_Body_item;                      /* BodyPart */
static int hf_p22_basic;                          /* T_basic */
static int hf_p22_ia5_text;                       /* IA5TextBodyPart */
static int hf_p22_g3_facsimile;                   /* G3FacsimileBodyPart */
static int hf_p22_g4_class1;                      /* G4Class1BodyPart */
static int hf_p22_teletex;                        /* TeletexBodyPart */
static int hf_p22_videotex;                       /* VideotexBodyPart */
static int hf_p22_encrypted_bp;                   /* EncryptedBodyPart */
static int hf_p22_message;                        /* MessageBodyPart */
static int hf_p22_mixed_mode;                     /* MixedModeBodyPart */
static int hf_p22_bilaterally_defined;            /* BilaterallyDefinedBodyPart */
static int hf_p22_nationally_defined;             /* NationallyDefinedBodyPart */
static int hf_p22_extended;                       /* ExtendedBodyPart */
static int hf_p22_extended_parameters;            /* INSTANCE_OF */
static int hf_p22_extended_data;                  /* INSTANCE_OF */
static int hf_p22_ia5text_parameters;             /* IA5TextParameters */
static int hf_p22_ia5text_data;                   /* IA5TextData */
static int hf_p22_repertoire;                     /* Repertoire */
static int hf_p22_g3facsimile_parameters;         /* G3FacsimileParameters */
static int hf_p22_g3facsimile_data;               /* G3FacsimileData */
static int hf_p22_number_of_pages;                /* INTEGER */
static int hf_p22_g3facsimile_non_basic_parameters;  /* G3FacsimileNonBasicParameters */
static int hf_p22_G3FacsimileData_item;           /* BIT_STRING */
static int hf_p22_G4Class1BodyPart_item;          /* Interchange_Data_Element */
static int hf_p22_MixedModeBodyPart_item;         /* Interchange_Data_Element */
static int hf_p22_teletex_parameters;             /* TeletexParameters */
static int hf_p22_teletex_data;                   /* TeletexData */
static int hf_p22_telex_compatible;               /* BOOLEAN */
static int hf_p22_teletex_non_basic_parameters;   /* TeletexNonBasicParameters */
static int hf_p22_TeletexData_item;               /* TeletexString */
static int hf_p22_videotex_parameters;            /* VideotexParameters */
static int hf_p22_videotex_data;                  /* VideotexData */
static int hf_p22_syntax;                         /* VideotexSyntax */
static int hf_p22_encrypted_parameters;           /* EncryptedParameters */
static int hf_p22_encrypted_data;                 /* EncryptedData */
static int hf_p22_algorithm_identifier;           /* AlgorithmIdentifier */
static int hf_p22_originator_certificates;        /* ExtendedCertificates */
static int hf_p22_message_parameters;             /* MessageParameters */
static int hf_p22_message_data;                   /* MessageData */
static int hf_p22_delivery_time;                  /* MessageDeliveryTime */
static int hf_p22_delivery_envelope;              /* OtherMessageDeliveryFields */
static int hf_p22_subject_ipm;                    /* SubjectIPMField */
static int hf_p22_ipn_originator;                 /* IPNOriginatorField */
static int hf_p22_ipm_intended_recipient;         /* IPMIntendedRecipientField */
static int hf_p22_conversion_eits;                /* ConversionEITsField */
static int hf_p22_notification_extensions;        /* NotificationExtensionsField */
static int hf_p22_non_receipt_reason;             /* NonReceiptReasonField */
static int hf_p22_discard_reason;                 /* DiscardReasonField */
static int hf_p22_auto_forward_comment;           /* AutoForwardCommentField */
static int hf_p22_returned_ipm;                   /* ReturnedIPMField */
static int hf_p22_nrn_extensions;                 /* NRNExtensionsField */
static int hf_p22_receipt_time;                   /* ReceiptTimeField */
static int hf_p22_acknowledgment_mode;            /* AcknowledgmentModeField */
static int hf_p22_suppl_receipt_info;             /* SupplReceiptInfoField */
static int hf_p22_rn_extensions;                  /* RNExtensionsField */
static int hf_p22_NotificationExtensionsField_item;  /* IPMSExtension */
static int hf_p22_NRNExtensionsField_item;        /* IPMSExtension */
static int hf_p22_RNExtensionsField_item;         /* IPMSExtension */
static int hf_p22_OtherNotificationTypeFields_item;  /* IPMSExtension */
static int hf_p22_advice;                         /* BodyPart */
static int hf_p22_next_available;                 /* Time */
static int hf_p22_new_address;                    /* ORDescriptor */
static int hf_p22_effective_from;                 /* Time */
static int hf_p22_assembly_instructions;          /* BodyPartReferences */
static int hf_p22_BodyPartReferences_item;        /* BodyPartReference */
static int hf_p22_stored_entry;                   /* SequenceNumber */
static int hf_p22_stored_content;                 /* SequenceNumber */
static int hf_p22_submitted_body_part;            /* INTEGER_1_MAX */
static int hf_p22_stored_body_part;               /* T_stored_body_part */
static int hf_p22_message_entry;                  /* SequenceNumber */
static int hf_p22_body_part_number;               /* BodyPartNumber */
static int hf_p22_Languages_item;                 /* Language */
static int hf_p22_BodyPartSignatures_item;        /* BodyPartSignatures_item */
static int hf_p22_body_part_signature;            /* BodyPartSignature */
static int hf_p22_originator_certificate_selector;  /* CertificateAssertion */
static int hf_p22_algorithmIdentifier;            /* AlgorithmIdentifier */
static int hf_p22_encrypted;                      /* BIT_STRING */
static int hf_p22_content_security_label;         /* SecurityLabel */
static int hf_p22_heading_security_label;         /* SecurityLabel */
static int hf_p22_body_part_security_labels;      /* SEQUENCE_OF_BodyPartSecurityLabel */
static int hf_p22_body_part_security_labels_item;  /* BodyPartSecurityLabel */
static int hf_p22_body_part_unlabelled;           /* NULL */
static int hf_p22_body_part_security_label;       /* SecurityLabel */
static int hf_p22_CirculationList_item;           /* CirculationMember */
static int hf_p22_circulation_recipient;          /* RecipientSpecifier */
static int hf_p22_checked;                        /* Checkmark */
static int hf_p22_simple;                         /* NULL */
static int hf_p22_timestamped;                    /* CirculationTime */
static int hf_p22_signed;                         /* CirculationSignature */
static int hf_p22_circulation_signature_algorithm_identifier;  /* CirculationSignatureAlgorithmIdentifier */
static int hf_p22_timestamp;                      /* CirculationTime */
static int hf_p22_circulation_signature_data;     /* CirculationSignatureData */
static int hf_p22_DistributionCodes_item;         /* DistributionCode */
static int hf_p22_oid_code;                       /* OBJECT_IDENTIFIER */
static int hf_p22_alphanumeric_code;              /* AlphaCode */
static int hf_p22_or_descriptor;                  /* ORDescriptor */
static int hf_p22_InformationCategories_item;     /* InformationCategory */
static int hf_p22_reference;                      /* OBJECT_IDENTIFIER */
static int hf_p22_description;                    /* DescriptionString */
static int hf_p22_ManualHandlingInstructions_item;  /* ManualHandlingInstruction */
static int hf_p22_GeneralTextParameters_item;     /* CharacterSetRegistration */
static int hf_p22_related_stored_file;            /* RelatedStoredFile */
static int hf_p22_contents_type;                  /* ContentsTypeParameter */
static int hf_p22_environment;                    /* EnvironmentParameter */
static int hf_p22_compression;                    /* CompressionParameter */
static int hf_p22_file_attributes;                /* FileAttributes */
static int hf_p22_FileTransferData_item;          /* EXTERNAL */
static int hf_p22_RelatedStoredFile_item;         /* RelatedStoredFile_item */
static int hf_p22_file_identifier;                /* FileIdentifier */
static int hf_p22_relationship;                   /* Relationship */
static int hf_p22_pathname_and_version;           /* PathnameandVersion */
static int hf_p22_cross_reference;                /* CrossReference */
static int hf_p22_pathname;                       /* Pathname_Attribute */
static int hf_p22_file_version;                   /* GraphicString */
static int hf_p22_application_cross_reference;    /* OCTET_STRING */
static int hf_p22_message_reference;              /* MessageReference */
static int hf_p22_body_part_reference;            /* INTEGER */
static int hf_p22_user_relative_identifier_ref;   /* PrintableString */
static int hf_p22_explicit_relationship;          /* ExplicitRelationship */
static int hf_p22_descriptive_relationship;       /* GraphicString */
static int hf_p22_document_type;                  /* T_document_type */
static int hf_p22_document_type_name;             /* Document_Type_Name */
static int hf_p22_parameter;                      /* T_parameter */
static int hf_p22_constraint_set_and_abstract_syntax;  /* T_constraint_set_and_abstract_syntax */
static int hf_p22_constraint_set_name;            /* Constraint_Set_Name */
static int hf_p22_abstract_syntax_name;           /* Abstract_Syntax_Name */
static int hf_p22_application_reference;          /* GeneralIdentifier */
static int hf_p22_machine;                        /* GeneralIdentifier */
static int hf_p22_operating_system;               /* OBJECT_IDENTIFIER */
static int hf_p22_user_visible_string;            /* T_user_visible_string */
static int hf_p22_user_visible_string_item;       /* GraphicString */
static int hf_p22_registered_identifier;          /* OBJECT_IDENTIFIER */
static int hf_p22_descriptive_identifier;         /* T_descriptive_identifier */
static int hf_p22_descriptive_identifier_item;    /* GraphicString */
static int hf_p22_compression_algorithm_id;       /* T_compression_algorithm_id */
static int hf_p22_compression_algorithm_param;    /* T_compression_algorithm_param */
static int hf_p22_permitted_actions;              /* Permitted_Actions_Attribute */
static int hf_p22_storage_account;                /* Account_Attribute */
static int hf_p22_date_and_time_of_creation;      /* Date_and_Time_Attribute */
static int hf_p22_date_and_time_of_last_modification;  /* Date_and_Time_Attribute */
static int hf_p22_date_and_time_of_last_read_access;  /* Date_and_Time_Attribute */
static int hf_p22_date_and_time_of_last_attribute_modification;  /* Date_and_Time_Attribute */
static int hf_p22_identity_of_creator;            /* User_Identity_Attribute */
static int hf_p22_identity_of_last_modifier;      /* User_Identity_Attribute */
static int hf_p22_identity_of_last_reader;        /* User_Identity_Attribute */
static int hf_p22_identity_of_last_attribute_modifier;  /* User_Identity_Attribute */
static int hf_p22_object_availability;            /* Object_Availability_Attribute */
static int hf_p22_object_size;                    /* Object_Size_Attribute */
static int hf_p22_future_object_size;             /* Object_Size_Attribute */
static int hf_p22_access_control;                 /* Access_Control_Attribute */
static int hf_p22_legal_qualifications;           /* Legal_Qualification_Attribute */
static int hf_p22_private_use;                    /* Private_Use_Attribute */
static int hf_p22_attribute_extensions;           /* Attribute_Extensions */
static int hf_p22_incomplete_pathname;            /* Pathname */
static int hf_p22_complete_pathname;              /* Pathname */
static int hf_p22_no_value_available;             /* NULL */
static int hf_p22_account_actual_values;          /* Account */
static int hf_p22_identity_actual_values;         /* User_Identity */
static int hf_p22_actual_values;                  /* SET_OF_Access_Control_Element */
static int hf_p22_actual_values_item;             /* Access_Control_Element */
static int hf_p22_action_list;                    /* Access_Request */
static int hf_p22_concurrency_access;             /* Concurrency_Access */
static int hf_p22_identity;                       /* User_Identity */
static int hf_p22_passwords;                      /* Access_Passwords */
static int hf_p22_location;                       /* Application_Entity_Title */
static int hf_p22_read_password;                  /* Password */
static int hf_p22_insert_password;                /* Password */
static int hf_p22_replace_password;               /* Password */
static int hf_p22_extend_password;                /* Password */
static int hf_p22_erase_password;                 /* Password */
static int hf_p22_read_attribute_password;        /* Password */
static int hf_p22_change_attribute_password;      /* Password */
static int hf_p22_delete_password;                /* Password */
static int hf_p22_pass_passwords;                 /* Pass_Passwords */
static int hf_p22_link_password;                  /* Password */
static int hf_p22_graphic_string;                 /* GraphicString */
static int hf_p22_octet_string;                   /* OCTET_STRING */
static int hf_p22_Pass_Passwords_item;            /* Password */
static int hf_p22_ap_title;                       /* AP_title */
static int hf_p22_ae_qualifier;                   /* AE_qualifier */
static int hf_p22_voice_message_duration;         /* INTEGER */
static int hf_p22_voice_encoding_type;            /* OBJECT_IDENTIFIER */
static int hf_p22_supplementary_information;      /* IA5String */
static int hf_p22_mts_identifier;                 /* MessageDeliveryIdentifier */
static int hf_p22_submission_proof;               /* SubmissionProof */
static int hf_p22_proof_of_submission;            /* ProofOfSubmission */
static int hf_p22_originating_MTA_certificate;    /* OriginatingMTACertificate */
static int hf_p22_message_submission_envelope;    /* MessageSubmissionEnvelope */
static int hf_p22_IPMSynopsis_item;               /* BodyPartSynopsis */
static int hf_p22_message_synopsis;               /* MessageBodyPartSynopsis */
static int hf_p22_non_message;                    /* NonMessageBodyPartSynopsis */
static int hf_p22_number;                         /* SequenceNumber */
static int hf_p22_synopsis;                       /* IPMSynopsis */
static int hf_p22_bp_type;                        /* OBJECT_IDENTIFIER */
static int hf_p22_bp_parameters;                  /* INSTANCE_OF */
static int hf_p22_size;                           /* INTEGER */
static int hf_p22_processed;                      /* BOOLEAN */
static int hf_p22_data;                           /* OBJECT_IDENTIFIER */
static int hf_p22_parameters;                     /* OBJECT_IDENTIFIER */
static int hf_p22_this_child_entry;               /* SequenceNumber */
static int hf_p22_position;                       /* INTEGER */
static int hf_p22_BodyPartSignatureVerification_item;  /* BodyPartSignatureVerification_item */
static int hf_p22_body_part_sequence_number;      /* BodyPartNumber */
static int hf_p22_body_part_signature_status;     /* SignatureStatus */
static int hf_p22_stored;                         /* SET_OF_SequenceNumber */
static int hf_p22_stored_item;                    /* SequenceNumber */
static int hf_p22_absent;                         /* NULL */
static int hf_p22_no_reply_received;              /* NULL */
static int hf_p22_received_replies;               /* SEQUENCE_OF_SequenceNumber */
static int hf_p22_received_replies_item;          /* SequenceNumber */
static int hf_p22_no_ipn_received;                /* NULL */
static int hf_p22_ipns_received;                  /* SEQUENCE_OF_SequenceNumber */
static int hf_p22_ipns_received_item;             /* SequenceNumber */
static int hf_p22_content_or_arguments;           /* T_content_or_arguments */
static int hf_p22_original_content;               /* OriginalContent */
static int hf_p22_original_security_arguments;    /* T_original_security_arguments */
static int hf_p22_original_content_integrity_check;  /* OriginalContentIntegrityCheck */
static int hf_p22_original_message_origin_authentication_check;  /* OriginalMessageOriginAuthenticationCheck */
static int hf_p22_original_message_token;         /* OriginalMessageToken */
static int hf_p22_security_diagnostic_code;       /* SecurityDiagnosticCode */
static int hf_p22_BodyPartTokens_item;            /* BodyPartTokens_item */
static int hf_p22_body_part_choice;               /* T_body_part_choice */
static int hf_p22_encryption_token;               /* EncryptionToken */
static int hf_p22_message_or_content_body_part;   /* BodyPartTokens */
static int hf_p22_encryption_algorithm_identifier;  /* AlgorithmIdentifier */
static int hf_p22_encrypted_key;                  /* BIT_STRING */
static int hf_p22_recipient_certificate_selector;  /* CertificateAssertion */
static int hf_p22_recipient_certificate;          /* Certificates */
static int hf_p22_ForwardedContentToken_item;     /* ForwardedContentToken_item */
static int hf_p22_body_part_token_choice;         /* T_body_part_token_choice */
static int hf_p22_forwarding_token;               /* MessageToken */
static int hf_p22_forwarded_content_token;        /* ForwardedContentToken */
static int hf_p22_choice;                         /* T_choice */
static int hf_p22_non_receipt_fields;             /* NonReceiptFields */
static int hf_p22_receipt_fields;                 /* ReceiptFields */
static int hf_p22_other_notification_type_fields;  /* OtherNotificationTypeFields */
/* named bits */
static int hf_p22_NotificationRequests_rn;
static int hf_p22_NotificationRequests_nrn;
static int hf_p22_NotificationRequests_ipm_return;
static int hf_p22_NotificationRequests_an_supported;
static int hf_p22_NotificationRequests_suppress_an;
static int hf_p22_Access_Request_read;
static int hf_p22_Access_Request_insert;
static int hf_p22_Access_Request_replace;
static int hf_p22_Access_Request_extend;
static int hf_p22_Access_Request_erase;
static int hf_p22_Access_Request_read_attribute;
static int hf_p22_Access_Request_change_attribute;
static int hf_p22_Access_Request_delete_object;
static int hf_p22_RecipientSecurityRequest_content_non_repudiation;
static int hf_p22_RecipientSecurityRequest_content_proof;
static int hf_p22_RecipientSecurityRequest_ipn_non_repudiation;
static int hf_p22_RecipientSecurityRequest_ipn_proof;

/* Initialize the subtree pointers */
static int ett_p22;
static int ett_p22_InformationObject;
static int ett_p22_IPM;
static int ett_p22_IPMSExtension;
static int ett_p22_Heading;
static int ett_p22_IPMIdentifier_U;
static int ett_p22_RecipientSpecifier;
static int ett_p22_ORDescriptor;
static int ett_p22_NotificationRequests;
static int ett_p22_RecipientExtensionsField;
static int ett_p22_AuthorizingUsersField;
static int ett_p22_PrimaryRecipientsField;
static int ett_p22_CopyRecipientsField;
static int ett_p22_BlindCopyRecipientsField;
static int ett_p22_ObsoletedIPMsField;
static int ett_p22_RelatedIPMsField;
static int ett_p22_ReplyRecipientsField;
static int ett_p22_ExtensionsField;
static int ett_p22_Body;
static int ett_p22_BodyPart;
static int ett_p22_T_basic;
static int ett_p22_ExtendedBodyPart;
static int ett_p22_IA5TextBodyPart;
static int ett_p22_IA5TextParameters;
static int ett_p22_G3FacsimileBodyPart;
static int ett_p22_G3FacsimileParameters;
static int ett_p22_G3FacsimileData;
static int ett_p22_G4Class1BodyPart;
static int ett_p22_MixedModeBodyPart;
static int ett_p22_TeletexBodyPart;
static int ett_p22_TeletexParameters;
static int ett_p22_TeletexData;
static int ett_p22_VideotexBodyPart;
static int ett_p22_VideotexParameters;
static int ett_p22_EncryptedBodyPart;
static int ett_p22_EncryptedParameters;
static int ett_p22_MessageBodyPart;
static int ett_p22_MessageParameters;
static int ett_p22_IPN;
static int ett_p22_CommonFields;
static int ett_p22_NonReceiptFields;
static int ett_p22_ReceiptFields;
static int ett_p22_NotificationExtensionsField;
static int ett_p22_NRNExtensionsField;
static int ett_p22_RNExtensionsField;
static int ett_p22_OtherNotificationTypeFields;
static int ett_p22_AbsenceAdvice;
static int ett_p22_ChangeOfAddressAdvice;
static int ett_p22_IPMAssemblyInstructions;
static int ett_p22_BodyPartReferences;
static int ett_p22_BodyPartReference;
static int ett_p22_T_stored_body_part;
static int ett_p22_Languages;
static int ett_p22_BodyPartSignatures;
static int ett_p22_BodyPartSignatures_item;
static int ett_p22_Signature;
static int ett_p22_IPMSecurityLabel;
static int ett_p22_SEQUENCE_OF_BodyPartSecurityLabel;
static int ett_p22_BodyPartSecurityLabel;
static int ett_p22_CirculationList;
static int ett_p22_CirculationMember;
static int ett_p22_Checkmark;
static int ett_p22_CirculationSignatureData;
static int ett_p22_CirculationSignature;
static int ett_p22_DistributionCodes;
static int ett_p22_DistributionCode;
static int ett_p22_InformationCategories;
static int ett_p22_InformationCategory;
static int ett_p22_ManualHandlingInstructions;
static int ett_p22_GeneralTextParameters;
static int ett_p22_FileTransferParameters;
static int ett_p22_FileTransferData;
static int ett_p22_RelatedStoredFile;
static int ett_p22_RelatedStoredFile_item;
static int ett_p22_FileIdentifier;
static int ett_p22_PathnameandVersion;
static int ett_p22_CrossReference;
static int ett_p22_MessageReference;
static int ett_p22_Relationship;
static int ett_p22_Contents_Type_Attribute;
static int ett_p22_T_document_type;
static int ett_p22_T_constraint_set_and_abstract_syntax;
static int ett_p22_EnvironmentParameter;
static int ett_p22_T_user_visible_string;
static int ett_p22_GeneralIdentifier;
static int ett_p22_T_descriptive_identifier;
static int ett_p22_CompressionParameter;
static int ett_p22_FileAttributes;
static int ett_p22_Pathname_Attribute;
static int ett_p22_Account_Attribute;
static int ett_p22_User_Identity_Attribute;
static int ett_p22_Access_Control_Attribute;
static int ett_p22_SET_OF_Access_Control_Element;
static int ett_p22_Access_Control_Element;
static int ett_p22_Access_Request;
static int ett_p22_Access_Passwords;
static int ett_p22_Password;
static int ett_p22_Pass_Passwords;
static int ett_p22_Application_Entity_Title;
static int ett_p22_VoiceParameters;
static int ett_p22_ForwardedContentParameters;
static int ett_p22_SubmissionProof;
static int ett_p22_IPMSynopsis;
static int ett_p22_BodyPartSynopsis;
static int ett_p22_MessageBodyPartSynopsis;
static int ett_p22_NonMessageBodyPartSynopsis;
static int ett_p22_BodyPartDescriptor;
static int ett_p22_BodyPartSignatureVerification;
static int ett_p22_BodyPartSignatureVerification_item;
static int ett_p22_IPMLocation;
static int ett_p22_SET_OF_SequenceNumber;
static int ett_p22_CorrelatedDeliveredReplies;
static int ett_p22_SEQUENCE_OF_SequenceNumber;
static int ett_p22_CorrelatedDeliveredIPNs;
static int ett_p22_RecipientSecurityRequest;
static int ett_p22_IpnSecurityResponse;
static int ett_p22_T_content_or_arguments;
static int ett_p22_T_original_security_arguments;
static int ett_p22_BodyPartTokens;
static int ett_p22_BodyPartTokens_item;
static int ett_p22_T_body_part_choice;
static int ett_p22_EncryptionToken;
static int ett_p22_ForwardedContentToken;
static int ett_p22_ForwardedContentToken_item;
static int ett_p22_T_body_part_token_choice;
static int ett_p22_T_choice;

static unsigned p22_dissect_nested_ipm(bool implicit_tag, asn1_ctx_t *actx, proto_tree *tree, tvbuff_t *tvb, unsigned offset, int hf_index, unsigned nesting);

/*--- Cyclic dependencies ---*/

/* IPMSExtension/value -> IPMSExtension/value */
static unsigned dissect_p22_T_value(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_);

/* IPM -> Body -> BodyPart -> BodyPart/basic -> MessageBodyPart -> MessageData -> IPM */
/*unsigned dissect_p22_IPM(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_);*/

/* NationallyDefinedBodyPart -> NationallyDefinedBodyPart */
static unsigned dissect_p22_NationallyDefinedBodyPart(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_);

/* Contents-Type-Attribute/document-type/parameter -> Contents-Type-Attribute/document-type/parameter */
static unsigned dissect_p22_T_parameter(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_);

/* CompressionParameter/compression-algorithm-param -> CompressionParameter/compression-algorithm-param */
static unsigned dissect_p22_T_compression_algorithm_param(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_);

/* IPMSynopsis -> BodyPartSynopsis -> MessageBodyPartSynopsis -> IPMSynopsis */
static unsigned dissect_p22_IPMSynopsis(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_);

/* BodyPartTokens -> BodyPartTokens/_item -> BodyPartTokens/_item/body-part-choice -> BodyPartTokens */
static unsigned dissect_p22_BodyPartTokens(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_);

/* ForwardedContentToken -> ForwardedContentToken/_item -> ForwardedContentToken/_item/body-part-choice -> ForwardedContentToken */
static unsigned dissect_p22_ForwardedContentToken(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_);




static unsigned
dissect_p22_Time(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_UTCTime(implicit_tag, actx, tree, tvb, offset, hf_index, NULL, NULL);

  return offset;
}



static unsigned
dissect_p22_LocalIPMIdentifier(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_restricted_string(implicit_tag, BER_UNI_TAG_PrintableString,
                                                        actx, tree, tvb, offset,
                                                        0, ub_local_ipm_identifier, hf_index, NULL);

  return offset;
}


static const ber_sequence_t IPMIdentifier_U_set[] = {
  { &hf_p22_user            , BER_CLASS_APP, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG, dissect_p1_ORName },
  { &hf_p22_user_relative_identifier, BER_CLASS_UNI, BER_UNI_TAG_PrintableString, BER_FLAGS_NOOWNTAG, dissect_p22_LocalIPMIdentifier },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_IPMIdentifier_U(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set(implicit_tag, actx, tree, tvb, offset,
                              IPMIdentifier_U_set, hf_index, ett_p22_IPMIdentifier_U);

  return offset;
}



static unsigned
dissect_p22_IPMIdentifier(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_tagged_type(implicit_tag, actx, tree, tvb, offset,
                                      hf_index, BER_CLASS_APP, 11, true, dissect_p22_IPMIdentifier_U);

  return offset;
}



static unsigned
dissect_p22_ThisIPMField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p22_IPMIdentifier(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}



static unsigned
dissect_p22_FreeFormName(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_restricted_string(implicit_tag, BER_UNI_TAG_TeletexString,
                                                        actx, tree, tvb, offset,
                                                        0, ub_free_form_name, hf_index, NULL);

  return offset;
}



static unsigned
dissect_p22_TelephoneNumber(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_restricted_string(implicit_tag, BER_UNI_TAG_PrintableString,
                                                        actx, tree, tvb, offset,
                                                        0, ub_telephone_number, hf_index, NULL);

  return offset;
}


static const ber_sequence_t ORDescriptor_set[] = {
  { &hf_p22_formal_name     , BER_CLASS_APP, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG, dissect_p1_ORName },
  { &hf_p22_free_form_name  , BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_FreeFormName },
  { &hf_p22_telephone_number, BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_TelephoneNumber },
  { NULL, 0, 0, 0, NULL }
};

unsigned
dissect_p22_ORDescriptor(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set(implicit_tag, actx, tree, tvb, offset,
                              ORDescriptor_set, hf_index, ett_p22_ORDescriptor);

  return offset;
}



static unsigned
dissect_p22_OriginatorField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p22_ORDescriptor(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}



static unsigned
dissect_p22_AuthorizingUsersSubfield(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p22_ORDescriptor(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}


static const ber_sequence_t AuthorizingUsersField_sequence_of[1] = {
  { &hf_p22_AuthorizingUsersField_item, BER_CLASS_UNI, BER_UNI_TAG_SET, BER_FLAGS_NOOWNTAG, dissect_p22_AuthorizingUsersSubfield },
};

static unsigned
dissect_p22_AuthorizingUsersField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      AuthorizingUsersField_sequence_of, hf_index, ett_p22_AuthorizingUsersField);

  return offset;
}


static int * const NotificationRequests_bits[] = {
  &hf_p22_NotificationRequests_rn,
  &hf_p22_NotificationRequests_nrn,
  &hf_p22_NotificationRequests_ipm_return,
  &hf_p22_NotificationRequests_an_supported,
  &hf_p22_NotificationRequests_suppress_an,
  NULL
};

static unsigned
dissect_p22_NotificationRequests(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_bitstring(implicit_tag, actx, tree, tvb, offset,
                                    NotificationRequests_bits, 5, hf_index, ett_p22_NotificationRequests,
                                    NULL);

  return offset;
}



static unsigned
dissect_p22_BOOLEAN(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_boolean(implicit_tag, actx, tree, tvb, offset, hf_index, NULL);

  return offset;
}



static unsigned
dissect_p22_T_type(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  const char *name = NULL;

    offset = dissect_ber_object_identifier_str(implicit_tag, actx, tree, tvb, offset, hf_index, &actx->external.direct_reference);


  name = oid_resolved_from_string(actx->pinfo->pool, actx->external.direct_reference);
  proto_item_append_text(tree, " (%s)", name ? name : actx->external.direct_reference);


  return offset;
}



static unsigned
dissect_p22_T_value(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  // IPMSExtension/value -> IPMSExtension/value
  increment_dissection_depth_by_n(actx->pinfo, 1);

  offset=call_ber_oid_callback(actx->external.direct_reference, tvb, offset, actx->pinfo, tree, NULL);


  decrement_dissection_depth_by_n(actx->pinfo, 1);
  return offset;
}


static const ber_sequence_t IPMSExtension_sequence[] = {
  { &hf_p22_type            , BER_CLASS_UNI, BER_UNI_TAG_OID, BER_FLAGS_NOOWNTAG, dissect_p22_T_type },
  { &hf_p22_value           , BER_CLASS_ANY, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG, dissect_p22_T_value },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_IPMSExtension(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   IPMSExtension_sequence, hf_index, ett_p22_IPMSExtension);

  return offset;
}


static const ber_sequence_t RecipientExtensionsField_set_of[1] = {
  { &hf_p22_RecipientExtensionsField_item, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_p22_IPMSExtension },
};

static unsigned
dissect_p22_RecipientExtensionsField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set_of(implicit_tag, actx, tree, tvb, offset,
                                 RecipientExtensionsField_set_of, hf_index, ett_p22_RecipientExtensionsField);

  return offset;
}


static const ber_sequence_t RecipientSpecifier_set[] = {
  { &hf_p22_recipient       , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_p22_ORDescriptor },
  { &hf_p22_notification_requests, BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_NotificationRequests },
  { &hf_p22_reply_requested , BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_BOOLEAN },
  { &hf_p22_recipient_extensions, BER_CLASS_CON, 3, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_RecipientExtensionsField },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_RecipientSpecifier(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set(implicit_tag, actx, tree, tvb, offset,
                              RecipientSpecifier_set, hf_index, ett_p22_RecipientSpecifier);

  return offset;
}



static unsigned
dissect_p22_PrimaryRecipientsSubfield(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p22_RecipientSpecifier(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}


static const ber_sequence_t PrimaryRecipientsField_sequence_of[1] = {
  { &hf_p22_PrimaryRecipientsField_item, BER_CLASS_UNI, BER_UNI_TAG_SET, BER_FLAGS_NOOWNTAG, dissect_p22_PrimaryRecipientsSubfield },
};

static unsigned
dissect_p22_PrimaryRecipientsField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      PrimaryRecipientsField_sequence_of, hf_index, ett_p22_PrimaryRecipientsField);

  return offset;
}



static unsigned
dissect_p22_CopyRecipientsSubfield(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p22_RecipientSpecifier(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}


static const ber_sequence_t CopyRecipientsField_sequence_of[1] = {
  { &hf_p22_CopyRecipientsField_item, BER_CLASS_UNI, BER_UNI_TAG_SET, BER_FLAGS_NOOWNTAG, dissect_p22_CopyRecipientsSubfield },
};

static unsigned
dissect_p22_CopyRecipientsField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      CopyRecipientsField_sequence_of, hf_index, ett_p22_CopyRecipientsField);

  return offset;
}



static unsigned
dissect_p22_BlindCopyRecipientsSubfield(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p22_RecipientSpecifier(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}


static const ber_sequence_t BlindCopyRecipientsField_sequence_of[1] = {
  { &hf_p22_BlindCopyRecipientsField_item, BER_CLASS_UNI, BER_UNI_TAG_SET, BER_FLAGS_NOOWNTAG, dissect_p22_BlindCopyRecipientsSubfield },
};

static unsigned
dissect_p22_BlindCopyRecipientsField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      BlindCopyRecipientsField_sequence_of, hf_index, ett_p22_BlindCopyRecipientsField);

  return offset;
}



static unsigned
dissect_p22_RepliedToIPMField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p22_IPMIdentifier(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}



static unsigned
dissect_p22_ObsoletedIPMsSubfield(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p22_IPMIdentifier(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}


static const ber_sequence_t ObsoletedIPMsField_sequence_of[1] = {
  { &hf_p22_ObsoletedIPMsField_item, BER_CLASS_APP, 11, BER_FLAGS_NOOWNTAG, dissect_p22_ObsoletedIPMsSubfield },
};

static unsigned
dissect_p22_ObsoletedIPMsField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      ObsoletedIPMsField_sequence_of, hf_index, ett_p22_ObsoletedIPMsField);

  return offset;
}



static unsigned
dissect_p22_RelatedIPMsSubfield(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p22_IPMIdentifier(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}


static const ber_sequence_t RelatedIPMsField_sequence_of[1] = {
  { &hf_p22_RelatedIPMsField_item, BER_CLASS_APP, 11, BER_FLAGS_NOOWNTAG, dissect_p22_RelatedIPMsSubfield },
};

static unsigned
dissect_p22_RelatedIPMsField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      RelatedIPMsField_sequence_of, hf_index, ett_p22_RelatedIPMsField);

  return offset;
}



static unsigned
dissect_p22_SubjectField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  tvbuff_t *subject=NULL;

    offset = dissect_ber_constrained_restricted_string(implicit_tag, BER_UNI_TAG_TeletexString,
                                                        actx, tree, tvb, offset,
                                                        0, ub_subject_field, hf_index, &subject);


  if(subject)
   col_append_fstr(actx->pinfo->cinfo, COL_INFO, " (%s)", tvb_get_string_enc(actx->pinfo->pool, subject, 0,
                                                                             tvb_reported_length(subject), ENC_T61));


  return offset;
}



static unsigned
dissect_p22_ExpiryTimeField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p22_Time(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}



static unsigned
dissect_p22_ReplyTimeField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p22_Time(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}



static unsigned
dissect_p22_ReplyRecipientsSubfield(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p22_ORDescriptor(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}


static const ber_sequence_t ReplyRecipientsField_sequence_of[1] = {
  { &hf_p22_ReplyRecipientsField_item, BER_CLASS_UNI, BER_UNI_TAG_SET, BER_FLAGS_NOOWNTAG, dissect_p22_ReplyRecipientsSubfield },
};

static unsigned
dissect_p22_ReplyRecipientsField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      ReplyRecipientsField_sequence_of, hf_index, ett_p22_ReplyRecipientsField);

  return offset;
}


static const value_string p22_ImportanceField_vals[] = {
  {   0, "low" },
  {   1, "normal" },
  {   2, "high" },
  { 0, NULL }
};


static unsigned
dissect_p22_ImportanceField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                  NULL);

  return offset;
}


static const value_string p22_SensitivityField_vals[] = {
  {   1, "personal" },
  {   2, "private" },
  {   3, "company-confidential" },
  { 0, NULL }
};


static unsigned
dissect_p22_SensitivityField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                  NULL);

  return offset;
}



static unsigned
dissect_p22_AutoForwardedField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_boolean(implicit_tag, actx, tree, tvb, offset, hf_index, NULL);

  return offset;
}


static const ber_sequence_t ExtensionsField_set_of[1] = {
  { &hf_p22_ExtensionsField_item, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_p22_IPMSExtension },
};

unsigned
dissect_p22_ExtensionsField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set_of(implicit_tag, actx, tree, tvb, offset,
                                 ExtensionsField_set_of, hf_index, ett_p22_ExtensionsField);

  return offset;
}


static const ber_sequence_t Heading_set[] = {
  { &hf_p22_this_IPM        , BER_CLASS_APP, 11, BER_FLAGS_NOOWNTAG, dissect_p22_ThisIPMField },
  { &hf_p22_originator      , BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_OriginatorField },
  { &hf_p22_authorizing_users, BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_AuthorizingUsersField },
  { &hf_p22_primary_recipients, BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_PrimaryRecipientsField },
  { &hf_p22_copy_recipients , BER_CLASS_CON, 3, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_CopyRecipientsField },
  { &hf_p22_blind_copy_recipients, BER_CLASS_CON, 4, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_BlindCopyRecipientsField },
  { &hf_p22_replied_to_IPM  , BER_CLASS_CON, 5, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_RepliedToIPMField },
  { &hf_p22_obsoleted_IPMs  , BER_CLASS_CON, 6, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_ObsoletedIPMsField },
  { &hf_p22_related_IPMs    , BER_CLASS_CON, 7, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_RelatedIPMsField },
  { &hf_p22_subject         , BER_CLASS_CON, 8, BER_FLAGS_OPTIONAL, dissect_p22_SubjectField },
  { &hf_p22_expiry_time     , BER_CLASS_CON, 9, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_ExpiryTimeField },
  { &hf_p22_reply_time      , BER_CLASS_CON, 10, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_ReplyTimeField },
  { &hf_p22_reply_recipients, BER_CLASS_CON, 11, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_ReplyRecipientsField },
  { &hf_p22_importance      , BER_CLASS_CON, 12, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_ImportanceField },
  { &hf_p22_sensitivity     , BER_CLASS_CON, 13, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_SensitivityField },
  { &hf_p22_auto_forwarded  , BER_CLASS_CON, 14, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_AutoForwardedField },
  { &hf_p22_extensions      , BER_CLASS_CON, 15, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_ExtensionsField },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_Heading(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set(implicit_tag, actx, tree, tvb, offset,
                              Heading_set, hf_index, ett_p22_Heading);

  return offset;
}


static const value_string p22_Repertoire_vals[] = {
  {   2, "ita2" },
  {   5, "ia5" },
  { 0, NULL }
};


static unsigned
dissect_p22_Repertoire(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                  NULL);

  return offset;
}


static const ber_sequence_t IA5TextParameters_set[] = {
  { &hf_p22_repertoire      , BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_Repertoire },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_IA5TextParameters(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set(implicit_tag, actx, tree, tvb, offset,
                              IA5TextParameters_set, hf_index, ett_p22_IA5TextParameters);

  return offset;
}



static unsigned
dissect_p22_IA5TextData(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_restricted_string(implicit_tag, BER_UNI_TAG_IA5String,
                                            actx, tree, tvb, offset, hf_index,
                                            NULL);

  return offset;
}


static const ber_sequence_t IA5TextBodyPart_sequence[] = {
  { &hf_p22_ia5text_parameters, BER_CLASS_UNI, BER_UNI_TAG_SET, BER_FLAGS_NOOWNTAG, dissect_p22_IA5TextParameters },
  { &hf_p22_ia5text_data    , BER_CLASS_UNI, BER_UNI_TAG_IA5String, BER_FLAGS_NOOWNTAG, dissect_p22_IA5TextData },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_IA5TextBodyPart(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   IA5TextBodyPart_sequence, hf_index, ett_p22_IA5TextBodyPart);

  return offset;
}



static unsigned
dissect_p22_INTEGER(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const ber_sequence_t G3FacsimileParameters_set[] = {
  { &hf_p22_number_of_pages , BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_INTEGER },
  { &hf_p22_g3facsimile_non_basic_parameters, BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p1_G3FacsimileNonBasicParameters },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_G3FacsimileParameters(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set(implicit_tag, actx, tree, tvb, offset,
                              G3FacsimileParameters_set, hf_index, ett_p22_G3FacsimileParameters);

  return offset;
}



static unsigned
dissect_p22_BIT_STRING(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_bitstring(implicit_tag, actx, tree, tvb, offset,
                                    NULL, 0, hf_index, -1,
                                    NULL);

  return offset;
}


static const ber_sequence_t G3FacsimileData_sequence_of[1] = {
  { &hf_p22_G3FacsimileData_item, BER_CLASS_UNI, BER_UNI_TAG_BITSTRING, BER_FLAGS_NOOWNTAG, dissect_p22_BIT_STRING },
};

static unsigned
dissect_p22_G3FacsimileData(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      G3FacsimileData_sequence_of, hf_index, ett_p22_G3FacsimileData);

  return offset;
}


static const ber_sequence_t G3FacsimileBodyPart_sequence[] = {
  { &hf_p22_g3facsimile_parameters, BER_CLASS_UNI, BER_UNI_TAG_SET, BER_FLAGS_NOOWNTAG, dissect_p22_G3FacsimileParameters },
  { &hf_p22_g3facsimile_data, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_p22_G3FacsimileData },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_G3FacsimileBodyPart(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   G3FacsimileBodyPart_sequence, hf_index, ett_p22_G3FacsimileBodyPart);

  return offset;
}



static unsigned
dissect_p22_Interchange_Data_Element(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
/* XXX Not implemented yet */


  return offset;
}


static const ber_sequence_t G4Class1BodyPart_sequence_of[1] = {
  { &hf_p22_G4Class1BodyPart_item, BER_CLASS_ANY, 0, BER_FLAGS_NOOWNTAG, dissect_p22_Interchange_Data_Element },
};

static unsigned
dissect_p22_G4Class1BodyPart(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      G4Class1BodyPart_sequence_of, hf_index, ett_p22_G4Class1BodyPart);

  return offset;
}


static const ber_sequence_t TeletexParameters_set[] = {
  { &hf_p22_number_of_pages , BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_INTEGER },
  { &hf_p22_telex_compatible, BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_BOOLEAN },
  { &hf_p22_teletex_non_basic_parameters, BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p1_TeletexNonBasicParameters },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_TeletexParameters(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set(implicit_tag, actx, tree, tvb, offset,
                              TeletexParameters_set, hf_index, ett_p22_TeletexParameters);

  return offset;
}



static unsigned
dissect_p22_TeletexString(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_restricted_string(implicit_tag, BER_UNI_TAG_TeletexString,
                                            actx, tree, tvb, offset, hf_index,
                                            NULL);

  return offset;
}


static const ber_sequence_t TeletexData_sequence_of[1] = {
  { &hf_p22_TeletexData_item, BER_CLASS_UNI, BER_UNI_TAG_TeletexString, BER_FLAGS_NOOWNTAG, dissect_p22_TeletexString },
};

static unsigned
dissect_p22_TeletexData(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      TeletexData_sequence_of, hf_index, ett_p22_TeletexData);

  return offset;
}


static const ber_sequence_t TeletexBodyPart_sequence[] = {
  { &hf_p22_teletex_parameters, BER_CLASS_UNI, BER_UNI_TAG_SET, BER_FLAGS_NOOWNTAG, dissect_p22_TeletexParameters },
  { &hf_p22_teletex_data    , BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_p22_TeletexData },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_TeletexBodyPart(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   TeletexBodyPart_sequence, hf_index, ett_p22_TeletexBodyPart);

  return offset;
}


static const value_string p22_VideotexSyntax_vals[] = {
  {   0, "ids" },
  {   1, "data-syntax1" },
  {   2, "data-syntax2" },
  {   3, "data-syntax3" },
  { 0, NULL }
};


static unsigned
dissect_p22_VideotexSyntax(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const ber_sequence_t VideotexParameters_set[] = {
  { &hf_p22_syntax          , BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_VideotexSyntax },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_VideotexParameters(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set(implicit_tag, actx, tree, tvb, offset,
                              VideotexParameters_set, hf_index, ett_p22_VideotexParameters);

  return offset;
}



static unsigned
dissect_p22_VideotexData(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_restricted_string(implicit_tag, BER_UNI_TAG_VideotexString,
                                            actx, tree, tvb, offset, hf_index,
                                            NULL);

  return offset;
}


static const ber_sequence_t VideotexBodyPart_sequence[] = {
  { &hf_p22_videotex_parameters, BER_CLASS_UNI, BER_UNI_TAG_SET, BER_FLAGS_NOOWNTAG, dissect_p22_VideotexParameters },
  { &hf_p22_videotex_data   , BER_CLASS_UNI, BER_UNI_TAG_VideotexString, BER_FLAGS_NOOWNTAG, dissect_p22_VideotexData },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_VideotexBodyPart(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   VideotexBodyPart_sequence, hf_index, ett_p22_VideotexBodyPart);

  return offset;
}


static const ber_sequence_t EncryptedParameters_set[] = {
  { &hf_p22_algorithm_identifier, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_x509af_AlgorithmIdentifier },
  { &hf_p22_originator_certificates, BER_CLASS_UNI, BER_UNI_TAG_SET, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG, dissect_p1_ExtendedCertificates },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_EncryptedParameters(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set(implicit_tag, actx, tree, tvb, offset,
                              EncryptedParameters_set, hf_index, ett_p22_EncryptedParameters);

  return offset;
}



static unsigned
dissect_p22_EncryptedData(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_bitstring(implicit_tag, actx, tree, tvb, offset,
                                    NULL, 0, hf_index, -1,
                                    NULL);

  return offset;
}


static const ber_sequence_t EncryptedBodyPart_sequence[] = {
  { &hf_p22_encrypted_parameters, BER_CLASS_UNI, BER_UNI_TAG_SET, BER_FLAGS_NOOWNTAG, dissect_p22_EncryptedParameters },
  { &hf_p22_encrypted_data  , BER_CLASS_UNI, BER_UNI_TAG_BITSTRING, BER_FLAGS_NOOWNTAG, dissect_p22_EncryptedData },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_EncryptedBodyPart(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   EncryptedBodyPart_sequence, hf_index, ett_p22_EncryptedBodyPart);

  return offset;
}


static const ber_sequence_t MessageParameters_set[] = {
  { &hf_p22_delivery_time   , BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p1_MessageDeliveryTime },
  { &hf_p22_delivery_envelope, BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p1_OtherMessageDeliveryFields },
  { NULL, 0, 0, 0, NULL }
};

unsigned
dissect_p22_MessageParameters(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set(implicit_tag, actx, tree, tvb, offset,
                              MessageParameters_set, hf_index, ett_p22_MessageParameters);

  return offset;
}



static unsigned
dissect_p22_MessageData(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p22_IPM(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}


static const ber_sequence_t MessageBodyPart_sequence[] = {
  { &hf_p22_message_parameters, BER_CLASS_UNI, BER_UNI_TAG_SET, BER_FLAGS_NOOWNTAG, dissect_p22_MessageParameters },
  { &hf_p22_message_data    , BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_p22_MessageData },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_MessageBodyPart(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   MessageBodyPart_sequence, hf_index, ett_p22_MessageBodyPart);

  return offset;
}


static const ber_sequence_t MixedModeBodyPart_sequence_of[1] = {
  { &hf_p22_MixedModeBodyPart_item, BER_CLASS_ANY, 0, BER_FLAGS_NOOWNTAG, dissect_p22_Interchange_Data_Element },
};

static unsigned
dissect_p22_MixedModeBodyPart(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      MixedModeBodyPart_sequence_of, hf_index, ett_p22_MixedModeBodyPart);

  return offset;
}



static unsigned
dissect_p22_BilaterallyDefinedBodyPart(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_octet_string(implicit_tag, actx, tree, tvb, offset, hf_index,
                                       NULL);

  return offset;
}



static unsigned
dissect_p22_NationallyDefinedBodyPart(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  // NationallyDefinedBodyPart -> NationallyDefinedBodyPart
  increment_dissection_depth_by_n(actx->pinfo, 1);
/* XXX Not implemented yet */


  decrement_dissection_depth_by_n(actx->pinfo, 1);
  return offset;
}


static const value_string p22_T_basic_vals[] = {
  {   0, "ia5-text" },
  {   3, "g3-facsimile" },
  {   4, "g4-class1" },
  {   5, "teletex" },
  {   6, "videotex" },
  {   8, "encrypted" },
  {   9, "message" },
  {  11, "mixed-mode" },
  {  14, "bilaterally-defined" },
  {   7, "nationally-defined" },
  { 0, NULL }
};

static const ber_choice_t T_basic_choice[] = {
  {   0, &hf_p22_ia5_text        , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_p22_IA5TextBodyPart },
  {   3, &hf_p22_g3_facsimile    , BER_CLASS_CON, 3, BER_FLAGS_IMPLTAG, dissect_p22_G3FacsimileBodyPart },
  {   4, &hf_p22_g4_class1       , BER_CLASS_CON, 4, BER_FLAGS_IMPLTAG, dissect_p22_G4Class1BodyPart },
  {   5, &hf_p22_teletex         , BER_CLASS_CON, 5, BER_FLAGS_IMPLTAG, dissect_p22_TeletexBodyPart },
  {   6, &hf_p22_videotex        , BER_CLASS_CON, 6, BER_FLAGS_IMPLTAG, dissect_p22_VideotexBodyPart },
  {   8, &hf_p22_encrypted_bp    , BER_CLASS_CON, 8, BER_FLAGS_IMPLTAG, dissect_p22_EncryptedBodyPart },
  {   9, &hf_p22_message         , BER_CLASS_CON, 9, BER_FLAGS_IMPLTAG, dissect_p22_MessageBodyPart },
  {  11, &hf_p22_mixed_mode      , BER_CLASS_CON, 11, BER_FLAGS_IMPLTAG, dissect_p22_MixedModeBodyPart },
  {  14, &hf_p22_bilaterally_defined, BER_CLASS_CON, 14, BER_FLAGS_IMPLTAG, dissect_p22_BilaterallyDefinedBodyPart },
  {   7, &hf_p22_nationally_defined, BER_CLASS_CON, 7, BER_FLAGS_IMPLTAG, dissect_p22_NationallyDefinedBodyPart },
  { 0, NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_T_basic(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 T_basic_choice, hf_index, ett_p22_T_basic,
                                 NULL);

  return offset;
}



static unsigned
dissect_p22_INSTANCE_OF(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_external_type(implicit_tag, tree, tvb, offset, actx, hf_index, NULL);

  return offset;
}


static const ber_sequence_t ExtendedBodyPart_sequence[] = {
  { &hf_p22_extended_parameters, BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_INSTANCE_OF },
  { &hf_p22_extended_data   , BER_CLASS_UNI, BER_UNI_TAG_EXTERNAL, BER_FLAGS_NOOWNTAG, dissect_p22_INSTANCE_OF },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_ExtendedBodyPart(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   ExtendedBodyPart_sequence, hf_index, ett_p22_ExtendedBodyPart);

  return offset;
}


static const value_string p22_BodyPart_vals[] = {
  {   0, "basic" },
  {   1, "extended" },
  { 0, NULL }
};

static const ber_choice_t BodyPart_choice[] = {
  {   0, &hf_p22_basic           , BER_CLASS_ANY/*choice*/, -1/*choice*/, BER_FLAGS_NOOWNTAG, dissect_p22_T_basic },
  {   1, &hf_p22_extended        , BER_CLASS_CON, 15, BER_FLAGS_IMPLTAG, dissect_p22_ExtendedBodyPart },
  { 0, NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_BodyPart(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 BodyPart_choice, hf_index, ett_p22_BodyPart,
                                 NULL);

  return offset;
}


static const ber_sequence_t Body_sequence_of[1] = {
  { &hf_p22_Body_item       , BER_CLASS_ANY/*choice*/, -1/*choice*/, BER_FLAGS_NOOWNTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_BodyPart },
};

static unsigned
dissect_p22_Body(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      Body_sequence_of, hf_index, ett_p22_Body);

  return offset;
}


static const ber_sequence_t IPM_sequence[] = {
  { &hf_p22_heading         , BER_CLASS_UNI, BER_UNI_TAG_SET, BER_FLAGS_NOOWNTAG, dissect_p22_Heading },
  { &hf_p22_body            , BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_p22_Body },
  { NULL, 0, 0, 0, NULL }
};

unsigned
dissect_p22_IPM(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  // IPM -> Body -> BodyPart -> BodyPart/basic -> MessageBodyPart -> MessageData -> IPM
  increment_dissection_depth_by_n(actx->pinfo, 6);
  /* IPM -> Body -> BodyPart -> BodyPart/basic -> MessageBodyPart -> MessageData -> IPM
   * can nest without limit.  Stop at P22_MAX_IPM_NESTING levels, and put the
   * dissection depth (which the generated code raised by P22_IPM_DEPTH_STEP
   * before this body) and the nesting counter back if an exception passes through,
   * as a caller (TPKT) may continue with the next PDU. */
  unsigned nesting = p_get_proto_depth(actx->pinfo, proto_p22);

  col_append_str(actx->pinfo->cinfo, COL_INFO, " Message");

  if (nesting >= P22_MAX_IPM_NESTING) {
    proto_tree_add_expert_remaining(tree, actx->pinfo, &ei_p22_ipm_too_deep, tvb, offset);
    offset = tvb_reported_length(tvb);
  } else {
    offset = p22_dissect_nested_ipm(implicit_tag, actx, tree, tvb, offset, hf_index, nesting);
  }



  decrement_dissection_depth_by_n(actx->pinfo, 6);
  return offset;
}



static unsigned
dissect_p22_SubjectIPMField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p22_IPMIdentifier(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}



static unsigned
dissect_p22_IPNOriginatorField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p22_ORDescriptor(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}



static unsigned
dissect_p22_IPMIntendedRecipientField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p22_ORDescriptor(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}



static unsigned
dissect_p22_ConversionEITsField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p1_EncodedInformationTypes(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}


static const ber_sequence_t NotificationExtensionsField_set_of[1] = {
  { &hf_p22_NotificationExtensionsField_item, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_p22_IPMSExtension },
};

static unsigned
dissect_p22_NotificationExtensionsField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set_of(implicit_tag, actx, tree, tvb, offset,
                                 NotificationExtensionsField_set_of, hf_index, ett_p22_NotificationExtensionsField);

  return offset;
}


const value_string p22_NonReceiptReasonField_vals[] = {
  {   0, "ipm-discarded" },
  {   1, "ipm-auto-forwarded" },
  { 0, NULL }
};


unsigned
dissect_p22_NonReceiptReasonField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                  NULL);

  return offset;
}


const value_string p22_DiscardReasonField_vals[] = {
  {   0, "ipm-expired" },
  {   1, "ipm-obsoleted" },
  {   2, "user-subscription-terminated" },
  {   3, "not-used" },
  { 0, NULL }
};


unsigned
dissect_p22_DiscardReasonField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                  NULL);

  return offset;
}



static unsigned
dissect_p22_AutoForwardComment(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_restricted_string(implicit_tag, BER_UNI_TAG_PrintableString,
                                                        actx, tree, tvb, offset,
                                                        0, ub_auto_forward_comment, hf_index, NULL);

  return offset;
}



static unsigned
dissect_p22_AutoForwardCommentField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p22_AutoForwardComment(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}



static unsigned
dissect_p22_ReturnedIPMField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p22_IPM(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}


static const ber_sequence_t NRNExtensionsField_set_of[1] = {
  { &hf_p22_NRNExtensionsField_item, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_p22_IPMSExtension },
};

static unsigned
dissect_p22_NRNExtensionsField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set_of(implicit_tag, actx, tree, tvb, offset,
                                 NRNExtensionsField_set_of, hf_index, ett_p22_NRNExtensionsField);

  return offset;
}


static const ber_sequence_t NonReceiptFields_set[] = {
  { &hf_p22_non_receipt_reason, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_p22_NonReceiptReasonField },
  { &hf_p22_discard_reason  , BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_DiscardReasonField },
  { &hf_p22_auto_forward_comment, BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_AutoForwardCommentField },
  { &hf_p22_returned_ipm    , BER_CLASS_CON, 3, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_ReturnedIPMField },
  { &hf_p22_nrn_extensions  , BER_CLASS_CON, 4, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_NRNExtensionsField },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_NonReceiptFields(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set(implicit_tag, actx, tree, tvb, offset,
                              NonReceiptFields_set, hf_index, ett_p22_NonReceiptFields);

  return offset;
}



unsigned
dissect_p22_ReceiptTimeField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p22_Time(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}


static const value_string p22_AcknowledgmentModeField_vals[] = {
  {   0, "manual" },
  {   1, "automatic" },
  { 0, NULL }
};


static unsigned
dissect_p22_AcknowledgmentModeField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                  NULL);

  return offset;
}



static unsigned
dissect_p22_SupplReceiptInfoField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p1_SupplementaryInformation(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}


static const ber_sequence_t RNExtensionsField_set_of[1] = {
  { &hf_p22_RNExtensionsField_item, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_p22_IPMSExtension },
};

static unsigned
dissect_p22_RNExtensionsField(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set_of(implicit_tag, actx, tree, tvb, offset,
                                 RNExtensionsField_set_of, hf_index, ett_p22_RNExtensionsField);

  return offset;
}


static const ber_sequence_t ReceiptFields_set[] = {
  { &hf_p22_receipt_time    , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_p22_ReceiptTimeField },
  { &hf_p22_acknowledgment_mode, BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_AcknowledgmentModeField },
  { &hf_p22_suppl_receipt_info, BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_SupplReceiptInfoField },
  { &hf_p22_rn_extensions   , BER_CLASS_CON, 3, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_RNExtensionsField },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_ReceiptFields(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set(implicit_tag, actx, tree, tvb, offset,
                              ReceiptFields_set, hf_index, ett_p22_ReceiptFields);

  return offset;
}


static const ber_sequence_t OtherNotificationTypeFields_set_of[1] = {
  { &hf_p22_OtherNotificationTypeFields_item, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_p22_IPMSExtension },
};

static unsigned
dissect_p22_OtherNotificationTypeFields(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set_of(implicit_tag, actx, tree, tvb, offset,
                                 OtherNotificationTypeFields_set_of, hf_index, ett_p22_OtherNotificationTypeFields);

  return offset;
}


static const value_string p22_T_choice_vals[] = {
  {   0, "non-receipt-fields" },
  {   1, "receipt-fields" },
  {   2, "other-notification-type-fields" },
  { 0, NULL }
};

static const ber_choice_t T_choice_choice[] = {
  {   0, &hf_p22_non_receipt_fields, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_p22_NonReceiptFields },
  {   1, &hf_p22_receipt_fields  , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_p22_ReceiptFields },
  {   2, &hf_p22_other_notification_type_fields, BER_CLASS_CON, 2, BER_FLAGS_IMPLTAG, dissect_p22_OtherNotificationTypeFields },
  { 0, NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_T_choice(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 T_choice_choice, hf_index, ett_p22_T_choice,
                                 NULL);

  return offset;
}


static const ber_sequence_t IPN_set[] = {
  { &hf_p22_subject_ipm     , BER_CLASS_APP, 11, BER_FLAGS_NOOWNTAG, dissect_p22_SubjectIPMField },
  { &hf_p22_ipn_originator  , BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_IPNOriginatorField },
  { &hf_p22_ipm_intended_recipient, BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_IPMIntendedRecipientField },
  { &hf_p22_conversion_eits , BER_CLASS_APP, 5, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG, dissect_p22_ConversionEITsField },
  { &hf_p22_notification_extensions, BER_CLASS_CON, 3, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_NotificationExtensionsField },
  { &hf_p22_choice          , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_p22_T_choice },
  { NULL, 0, 0, 0, NULL }
};

unsigned
dissect_p22_IPN(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {

 col_append_str(actx->pinfo->cinfo, COL_INFO, " Notification");

    offset = dissect_ber_set(implicit_tag, actx, tree, tvb, offset,
                              IPN_set, hf_index, ett_p22_IPN);



  return offset;
}


const value_string p22_InformationObject_vals[] = {
  {   0, "ipm" },
  {   1, "ipn" },
  { 0, NULL }
};

static const ber_choice_t InformationObject_choice[] = {
  {   0, &hf_p22_ipm             , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_p22_IPM },
  {   1, &hf_p22_ipn             , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_p22_IPN },
  { 0, NULL, 0, 0, 0, NULL }
};

unsigned
dissect_p22_InformationObject(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 InformationObject_choice, hf_index, ett_p22_InformationObject,
                                 NULL);

  return offset;
}



static const ber_sequence_t AbsenceAdvice_sequence[] = {
  { &hf_p22_advice          , BER_CLASS_ANY/*choice*/, -1/*choice*/, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_BodyPart },
  { &hf_p22_next_available  , BER_CLASS_UNI, BER_UNI_TAG_UTCTime, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG, dissect_p22_Time },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_AbsenceAdvice(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   AbsenceAdvice_sequence, hf_index, ett_p22_AbsenceAdvice);

  return offset;
}


static const ber_sequence_t ChangeOfAddressAdvice_sequence[] = {
  { &hf_p22_new_address     , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_p22_ORDescriptor },
  { &hf_p22_effective_from  , BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_Time },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_ChangeOfAddressAdvice(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   ChangeOfAddressAdvice_sequence, hf_index, ett_p22_ChangeOfAddressAdvice);

  return offset;
}



static unsigned
dissect_p22_INTEGER_1_MAX(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_integer64(implicit_tag, actx, tree, tvb, offset,
                                                            1U, NO_BOUND, hf_index, NULL);

  return offset;
}



static unsigned
dissect_p22_BodyPartNumber(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_integer64(implicit_tag, actx, tree, tvb, offset,
                                                            1U, NO_BOUND, hf_index, NULL);

  return offset;
}


static const ber_sequence_t T_stored_body_part_sequence[] = {
  { &hf_p22_message_entry   , BER_CLASS_UNI, BER_UNI_TAG_INTEGER, BER_FLAGS_NOOWNTAG, dissect_p7_SequenceNumber },
  { &hf_p22_body_part_number, BER_CLASS_UNI, BER_UNI_TAG_INTEGER, BER_FLAGS_NOOWNTAG, dissect_p22_BodyPartNumber },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_T_stored_body_part(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   T_stored_body_part_sequence, hf_index, ett_p22_T_stored_body_part);

  return offset;
}


static const value_string p22_BodyPartReference_vals[] = {
  {   0, "stored-entry" },
  {   1, "stored-content" },
  {   2, "submitted-body-part" },
  {   3, "stored-body-part" },
  { 0, NULL }
};

static const ber_choice_t BodyPartReference_choice[] = {
  {   0, &hf_p22_stored_entry    , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_p7_SequenceNumber },
  {   1, &hf_p22_stored_content  , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_p7_SequenceNumber },
  {   2, &hf_p22_submitted_body_part, BER_CLASS_CON, 2, BER_FLAGS_IMPLTAG, dissect_p22_INTEGER_1_MAX },
  {   3, &hf_p22_stored_body_part, BER_CLASS_CON, 3, BER_FLAGS_IMPLTAG, dissect_p22_T_stored_body_part },
  { 0, NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_BodyPartReference(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 BodyPartReference_choice, hf_index, ett_p22_BodyPartReference,
                                 NULL);

  return offset;
}


static const ber_sequence_t BodyPartReferences_sequence_of[1] = {
  { &hf_p22_BodyPartReferences_item, BER_CLASS_ANY/*choice*/, -1/*choice*/, BER_FLAGS_NOOWNTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_BodyPartReference },
};

static unsigned
dissect_p22_BodyPartReferences(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      BodyPartReferences_sequence_of, hf_index, ett_p22_BodyPartReferences);

  return offset;
}


static const ber_sequence_t IPMAssemblyInstructions_set[] = {
  { &hf_p22_assembly_instructions, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_p22_BodyPartReferences },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_IPMAssemblyInstructions(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set(implicit_tag, actx, tree, tvb, offset,
                              IPMAssemblyInstructions_set, hf_index, ett_p22_IPMAssemblyInstructions);

  return offset;
}



static unsigned
dissect_p22_IncompleteCopy(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_null(implicit_tag, actx, tree, tvb, offset, hf_index);

  return offset;
}



static unsigned
dissect_p22_Language(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_restricted_string(implicit_tag, BER_UNI_TAG_PrintableString,
                                                        actx, tree, tvb, offset,
                                                        2, 5, hf_index, NULL);

  return offset;
}


static const ber_sequence_t Languages_set_of[1] = {
  { &hf_p22_Languages_item  , BER_CLASS_UNI, BER_UNI_TAG_PrintableString, BER_FLAGS_NOOWNTAG, dissect_p22_Language },
};

static unsigned
dissect_p22_Languages(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set_of(implicit_tag, actx, tree, tvb, offset,
                                 Languages_set_of, hf_index, ett_p22_Languages);

  return offset;
}


static const value_string p22_AutoSubmitted_vals[] = {
  {   0, "not-auto-submitted" },
  {   1, "auto-generated" },
  {   2, "auto-replied" },
  { 0, NULL }
};


static unsigned
dissect_p22_AutoSubmitted(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                  NULL);

  return offset;
}


static const ber_sequence_t Signature_sequence[] = {
  { &hf_p22_algorithmIdentifier, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_x509af_AlgorithmIdentifier },
  { &hf_p22_encrypted       , BER_CLASS_UNI, BER_UNI_TAG_BITSTRING, BER_FLAGS_NOOWNTAG, dissect_p22_BIT_STRING },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_Signature(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   Signature_sequence, hf_index, ett_p22_Signature);

  return offset;
}



static unsigned
dissect_p22_BodyPartSignature(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p22_Signature(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}


static const ber_sequence_t BodyPartSignatures_item_set[] = {
  { &hf_p22_body_part_number, BER_CLASS_UNI, BER_UNI_TAG_INTEGER, BER_FLAGS_NOOWNTAG, dissect_p22_BodyPartNumber },
  { &hf_p22_body_part_signature, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_p22_BodyPartSignature },
  { &hf_p22_originator_certificate_selector, BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_x509ce_CertificateAssertion },
  { &hf_p22_originator_certificates, BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p1_ExtendedCertificates },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_BodyPartSignatures_item(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set(implicit_tag, actx, tree, tvb, offset,
                              BodyPartSignatures_item_set, hf_index, ett_p22_BodyPartSignatures_item);

  return offset;
}


static const ber_sequence_t BodyPartSignatures_set_of[1] = {
  { &hf_p22_BodyPartSignatures_item, BER_CLASS_UNI, BER_UNI_TAG_SET, BER_FLAGS_NOOWNTAG, dissect_p22_BodyPartSignatures_item },
};

static unsigned
dissect_p22_BodyPartSignatures(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set_of(implicit_tag, actx, tree, tvb, offset,
                                 BodyPartSignatures_set_of, hf_index, ett_p22_BodyPartSignatures);

  return offset;
}



static unsigned
dissect_p22_NULL(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_null(implicit_tag, actx, tree, tvb, offset, hf_index);

  return offset;
}


static const value_string p22_BodyPartSecurityLabel_vals[] = {
  {   0, "body-part-unlabelled" },
  {   1, "body-part-security-label" },
  { 0, NULL }
};

static const ber_choice_t BodyPartSecurityLabel_choice[] = {
  {   0, &hf_p22_body_part_unlabelled, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_p22_NULL },
  {   1, &hf_p22_body_part_security_label, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_p1_SecurityLabel },
  { 0, NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_BodyPartSecurityLabel(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 BodyPartSecurityLabel_choice, hf_index, ett_p22_BodyPartSecurityLabel,
                                 NULL);

  return offset;
}


static const ber_sequence_t SEQUENCE_OF_BodyPartSecurityLabel_sequence_of[1] = {
  { &hf_p22_body_part_security_labels_item, BER_CLASS_ANY/*choice*/, -1/*choice*/, BER_FLAGS_NOOWNTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_BodyPartSecurityLabel },
};

static unsigned
dissect_p22_SEQUENCE_OF_BodyPartSecurityLabel(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      SEQUENCE_OF_BodyPartSecurityLabel_sequence_of, hf_index, ett_p22_SEQUENCE_OF_BodyPartSecurityLabel);

  return offset;
}


static const ber_sequence_t IPMSecurityLabel_sequence[] = {
  { &hf_p22_content_security_label, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_p1_SecurityLabel },
  { &hf_p22_heading_security_label, BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p1_SecurityLabel },
  { &hf_p22_body_part_security_labels, BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_SEQUENCE_OF_BodyPartSecurityLabel },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_IPMSecurityLabel(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   IPMSecurityLabel_sequence, hf_index, ett_p22_IPMSecurityLabel);

  return offset;
}



static unsigned
dissect_p22_AuthorizationTime(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_GeneralizedTime(implicit_tag, actx, tree, tvb, offset, hf_index);

  return offset;
}



static unsigned
dissect_p22_CirculationTime(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_GeneralizedTime(implicit_tag, actx, tree, tvb, offset, hf_index);

  return offset;
}



static unsigned
dissect_p22_CirculationSignatureAlgorithmIdentifier(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_x509af_AlgorithmIdentifier(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}


static const ber_sequence_t CirculationSignatureData_sequence[] = {
  { &hf_p22_circulation_signature_algorithm_identifier, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_p22_CirculationSignatureAlgorithmIdentifier },
  { &hf_p22_this_IPM        , BER_CLASS_APP, 11, BER_FLAGS_NOOWNTAG, dissect_p22_ThisIPMField },
  { &hf_p22_timestamp       , BER_CLASS_UNI, BER_UNI_TAG_GeneralizedTime, BER_FLAGS_NOOWNTAG, dissect_p22_CirculationTime },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_CirculationSignatureData(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   CirculationSignatureData_sequence, hf_index, ett_p22_CirculationSignatureData);

  return offset;
}


static const ber_sequence_t CirculationSignature_sequence[] = {
  { &hf_p22_circulation_signature_data, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_p22_CirculationSignatureData },
  { &hf_p22_algorithm_identifier, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_x509af_AlgorithmIdentifier },
  { &hf_p22_encrypted       , BER_CLASS_UNI, BER_UNI_TAG_BITSTRING, BER_FLAGS_NOOWNTAG, dissect_p22_BIT_STRING },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_CirculationSignature(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   CirculationSignature_sequence, hf_index, ett_p22_CirculationSignature);

  return offset;
}


static const value_string p22_Checkmark_vals[] = {
  {   0, "simple" },
  {   1, "timestamped" },
  {   2, "signed" },
  { 0, NULL }
};

static const ber_choice_t Checkmark_choice[] = {
  {   0, &hf_p22_simple          , BER_CLASS_UNI, BER_UNI_TAG_NULL, BER_FLAGS_NOOWNTAG, dissect_p22_NULL },
  {   1, &hf_p22_timestamped     , BER_CLASS_UNI, BER_UNI_TAG_GeneralizedTime, BER_FLAGS_NOOWNTAG, dissect_p22_CirculationTime },
  {   2, &hf_p22_signed          , BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_p22_CirculationSignature },
  { 0, NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_Checkmark(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 Checkmark_choice, hf_index, ett_p22_Checkmark,
                                 NULL);

  return offset;
}


static const ber_sequence_t CirculationMember_set[] = {
  { &hf_p22_circulation_recipient, BER_CLASS_UNI, BER_UNI_TAG_SET, BER_FLAGS_NOOWNTAG, dissect_p22_RecipientSpecifier },
  { &hf_p22_checked         , BER_CLASS_ANY/*choice*/, -1/*choice*/, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_Checkmark },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_CirculationMember(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set(implicit_tag, actx, tree, tvb, offset,
                              CirculationMember_set, hf_index, ett_p22_CirculationMember);

  return offset;
}


static const ber_sequence_t CirculationList_sequence_of[1] = {
  { &hf_p22_CirculationList_item, BER_CLASS_UNI, BER_UNI_TAG_SET, BER_FLAGS_NOOWNTAG, dissect_p22_CirculationMember },
};

static unsigned
dissect_p22_CirculationList(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                                  2, ub_circulation_list_members, CirculationList_sequence_of, hf_index, ett_p22_CirculationList);

  return offset;
}



static unsigned
dissect_p22_CirculationListIndicator(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_null(implicit_tag, actx, tree, tvb, offset, hf_index);

  return offset;
}



static unsigned
dissect_p22_OBJECT_IDENTIFIER(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_object_identifier(implicit_tag, actx, tree, tvb, offset, hf_index, NULL);

  return offset;
}



static unsigned
dissect_p22_AlphaCode(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p1_UniversalOrBMPString(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}


static const ber_sequence_t DistributionCode_sequence[] = {
  { &hf_p22_oid_code        , BER_CLASS_UNI, BER_UNI_TAG_OID, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG, dissect_p22_OBJECT_IDENTIFIER },
  { &hf_p22_alphanumeric_code, BER_CLASS_UNI, BER_UNI_TAG_SET, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG, dissect_p22_AlphaCode },
  { &hf_p22_or_descriptor   , BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_ORDescriptor },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_DistributionCode(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   DistributionCode_sequence, hf_index, ett_p22_DistributionCode);

  return offset;
}


static const ber_sequence_t DistributionCodes_sequence_of[1] = {
  { &hf_p22_DistributionCodes_item, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_p22_DistributionCode },
};

static unsigned
dissect_p22_DistributionCodes(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                                  1, ub_distribution_codes, DistributionCodes_sequence_of, hf_index, ett_p22_DistributionCodes);

  return offset;
}



static unsigned
dissect_p22_ExtendedSubject(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p1_UniversalOrBMPString(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}



static unsigned
dissect_p22_DescriptionString(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p1_UniversalOrBMPString(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}


static const ber_sequence_t InformationCategory_sequence[] = {
  { &hf_p22_reference       , BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_OBJECT_IDENTIFIER },
  { &hf_p22_description     , BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_DescriptionString },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_InformationCategory(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   InformationCategory_sequence, hf_index, ett_p22_InformationCategory);

  return offset;
}


static const ber_sequence_t InformationCategories_sequence_of[1] = {
  { &hf_p22_InformationCategories_item, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_p22_InformationCategory },
};

static unsigned
dissect_p22_InformationCategories(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                                  1, ub_information_categories, InformationCategories_sequence_of, hf_index, ett_p22_InformationCategories);

  return offset;
}



static unsigned
dissect_p22_ManualHandlingInstruction(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p1_UniversalOrBMPString(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}


static const ber_sequence_t ManualHandlingInstructions_sequence_of[1] = {
  { &hf_p22_ManualHandlingInstructions_item, BER_CLASS_UNI, BER_UNI_TAG_SET, BER_FLAGS_NOOWNTAG, dissect_p22_ManualHandlingInstruction },
};

static unsigned
dissect_p22_ManualHandlingInstructions(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                                  1, ub_manual_handling_instructions, ManualHandlingInstructions_sequence_of, hf_index, ett_p22_ManualHandlingInstructions);

  return offset;
}



static unsigned
dissect_p22_OriginatorsReference(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p1_UniversalOrBMPString(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}



static unsigned
dissect_p22_PrecedencePolicyIdentifier(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_object_identifier(implicit_tag, actx, tree, tvb, offset, hf_index, NULL);

  return offset;
}



static unsigned
dissect_p22_Precedence(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_constrained_integer(implicit_tag, actx, tree, tvb, offset,
                                                            0U, ub_precedence, hf_index, NULL);

  return offset;
}



static unsigned
dissect_p22_CharacterSetRegistration(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  uint32_t crs;
    offset = dissect_ber_constrained_integer(implicit_tag, actx, tree, tvb, offset,
                                                            1U, 32767U, hf_index, &crs);


  if(actx->created_item)
    proto_item_append_text(actx->created_item, " (%s)", val_to_str_const(crs, charsetreg_vals, "unknown"));


  return offset;
}


static const ber_sequence_t GeneralTextParameters_set_of[1] = {
  { &hf_p22_GeneralTextParameters_item, BER_CLASS_UNI, BER_UNI_TAG_INTEGER, BER_FLAGS_NOOWNTAG, dissect_p22_CharacterSetRegistration },
};

static unsigned
dissect_p22_GeneralTextParameters(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set_of(implicit_tag, actx, tree, tvb, offset,
                                 GeneralTextParameters_set_of, hf_index, ett_p22_GeneralTextParameters);

  return offset;
}



static unsigned
dissect_p22_GeneralTextData(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_restricted_string(implicit_tag, BER_UNI_TAG_GeneralString,
                                            actx, tree, tvb, offset, hf_index,
                                            NULL);

  return offset;
}


static const value_string p22_Pathname_Attribute_vals[] = {
  {   0, "incomplete-pathname" },
  {  23, "complete-pathname" },
  { 0, NULL }
};

static const ber_choice_t Pathname_Attribute_choice[] = {
  {   0, &hf_p22_incomplete_pathname, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_ftam_Pathname },
  {  23, &hf_p22_complete_pathname, BER_CLASS_CON, 23, BER_FLAGS_IMPLTAG, dissect_ftam_Pathname },
  { 0, NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_Pathname_Attribute(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 Pathname_Attribute_choice, hf_index, ett_p22_Pathname_Attribute,
                                 NULL);

  return offset;
}



static unsigned
dissect_p22_GraphicString(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_restricted_string(implicit_tag, BER_UNI_TAG_GraphicString,
                                            actx, tree, tvb, offset, hf_index,
                                            NULL);

  return offset;
}


static const ber_sequence_t PathnameandVersion_sequence[] = {
  { &hf_p22_pathname        , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_Pathname_Attribute },
  { &hf_p22_file_version    , BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_GraphicString },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_PathnameandVersion(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   PathnameandVersion_sequence, hf_index, ett_p22_PathnameandVersion);

  return offset;
}



static unsigned
dissect_p22_OCTET_STRING(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_octet_string(implicit_tag, actx, tree, tvb, offset, hf_index,
                                       NULL);

  return offset;
}



static unsigned
dissect_p22_PrintableString(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_restricted_string(implicit_tag, BER_UNI_TAG_PrintableString,
                                            actx, tree, tvb, offset, hf_index,
                                            NULL);

  return offset;
}


static const ber_sequence_t MessageReference_set[] = {
  { &hf_p22_user            , BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p1_ORName },
  { &hf_p22_user_relative_identifier_ref, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_p22_PrintableString },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_MessageReference(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set(implicit_tag, actx, tree, tvb, offset,
                              MessageReference_set, hf_index, ett_p22_MessageReference);

  return offset;
}


static const ber_sequence_t CrossReference_sequence[] = {
  { &hf_p22_application_cross_reference, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_p22_OCTET_STRING },
  { &hf_p22_message_reference, BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_MessageReference },
  { &hf_p22_body_part_reference, BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_INTEGER },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_CrossReference(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   CrossReference_sequence, hf_index, ett_p22_CrossReference);

  return offset;
}


static const value_string p22_FileIdentifier_vals[] = {
  {   0, "pathname-and-version" },
  {   1, "cross-reference" },
  { 0, NULL }
};

static const ber_choice_t FileIdentifier_choice[] = {
  {   0, &hf_p22_pathname_and_version, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_p22_PathnameandVersion },
  {   1, &hf_p22_cross_reference , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_p22_CrossReference },
  { 0, NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_FileIdentifier(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 FileIdentifier_choice, hf_index, ett_p22_FileIdentifier,
                                 NULL);

  return offset;
}


static const value_string p22_ExplicitRelationship_vals[] = {
  {   0, "unspecified" },
  {   1, "new-file" },
  {   2, "replacement" },
  {   3, "extension" },
  { 0, NULL }
};


static unsigned
dissect_p22_ExplicitRelationship(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const value_string p22_Relationship_vals[] = {
  {   0, "explicit-relationship" },
  {   1, "descriptive-relationship" },
  { 0, NULL }
};

static const ber_choice_t Relationship_choice[] = {
  {   0, &hf_p22_explicit_relationship, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_p22_ExplicitRelationship },
  {   1, &hf_p22_descriptive_relationship, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_p22_GraphicString },
  { 0, NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_Relationship(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 Relationship_choice, hf_index, ett_p22_Relationship,
                                 NULL);

  return offset;
}


static const ber_sequence_t RelatedStoredFile_item_sequence[] = {
  { &hf_p22_file_identifier , BER_CLASS_ANY/*choice*/, -1/*choice*/, BER_FLAGS_NOOWNTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_FileIdentifier },
  { &hf_p22_relationship    , BER_CLASS_ANY/*choice*/, -1/*choice*/, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_Relationship },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_RelatedStoredFile_item(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   RelatedStoredFile_item_sequence, hf_index, ett_p22_RelatedStoredFile_item);

  return offset;
}


static const ber_sequence_t RelatedStoredFile_set_of[1] = {
  { &hf_p22_RelatedStoredFile_item, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_p22_RelatedStoredFile_item },
};

static unsigned
dissect_p22_RelatedStoredFile(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set_of(implicit_tag, actx, tree, tvb, offset,
                                 RelatedStoredFile_set_of, hf_index, ett_p22_RelatedStoredFile);

  return offset;
}



static unsigned
dissect_p22_Document_Type_Name(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_object_identifier(implicit_tag, actx, tree, tvb, offset, hf_index, NULL);

  return offset;
}



static unsigned
dissect_p22_T_parameter(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  // Contents-Type-Attribute/document-type/parameter -> Contents-Type-Attribute/document-type/parameter
  increment_dissection_depth_by_n(actx->pinfo, 1);
/* XXX: Not implemented yet */


  decrement_dissection_depth_by_n(actx->pinfo, 1);
  return offset;
}


static const ber_sequence_t T_document_type_sequence[] = {
  { &hf_p22_document_type_name, BER_CLASS_UNI, BER_UNI_TAG_OID, BER_FLAGS_NOOWNTAG, dissect_p22_Document_Type_Name },
  { &hf_p22_parameter       , BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_T_parameter },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_T_document_type(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   T_document_type_sequence, hf_index, ett_p22_T_document_type);

  return offset;
}



static unsigned
dissect_p22_Constraint_Set_Name(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_object_identifier(implicit_tag, actx, tree, tvb, offset, hf_index, NULL);

  return offset;
}



static unsigned
dissect_p22_Abstract_Syntax_Name(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_object_identifier(implicit_tag, actx, tree, tvb, offset, hf_index, NULL);

  return offset;
}


static const ber_sequence_t T_constraint_set_and_abstract_syntax_sequence[] = {
  { &hf_p22_constraint_set_name, BER_CLASS_UNI, BER_UNI_TAG_OID, BER_FLAGS_NOOWNTAG, dissect_p22_Constraint_Set_Name },
  { &hf_p22_abstract_syntax_name, BER_CLASS_UNI, BER_UNI_TAG_OID, BER_FLAGS_NOOWNTAG, dissect_p22_Abstract_Syntax_Name },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_T_constraint_set_and_abstract_syntax(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   T_constraint_set_and_abstract_syntax_sequence, hf_index, ett_p22_T_constraint_set_and_abstract_syntax);

  return offset;
}


static const value_string p22_Contents_Type_Attribute_vals[] = {
  {   0, "document-type" },
  {   1, "constraint-set-and-abstract-syntax" },
  { 0, NULL }
};

static const ber_choice_t Contents_Type_Attribute_choice[] = {
  {   0, &hf_p22_document_type   , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_p22_T_document_type },
  {   1, &hf_p22_constraint_set_and_abstract_syntax, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_p22_T_constraint_set_and_abstract_syntax },
  { 0, NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_Contents_Type_Attribute(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 Contents_Type_Attribute_choice, hf_index, ett_p22_Contents_Type_Attribute,
                                 NULL);

  return offset;
}



static unsigned
dissect_p22_ContentsTypeParameter(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p22_Contents_Type_Attribute(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}


static const ber_sequence_t T_descriptive_identifier_sequence_of[1] = {
  { &hf_p22_descriptive_identifier_item, BER_CLASS_UNI, BER_UNI_TAG_GraphicString, BER_FLAGS_NOOWNTAG, dissect_p22_GraphicString },
};

static unsigned
dissect_p22_T_descriptive_identifier(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      T_descriptive_identifier_sequence_of, hf_index, ett_p22_T_descriptive_identifier);

  return offset;
}


static const value_string p22_GeneralIdentifier_vals[] = {
  {   0, "registered-identifier" },
  {   1, "descriptive-identifier" },
  { 0, NULL }
};

static const ber_choice_t GeneralIdentifier_choice[] = {
  {   0, &hf_p22_registered_identifier, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_p22_OBJECT_IDENTIFIER },
  {   1, &hf_p22_descriptive_identifier, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_p22_T_descriptive_identifier },
  { 0, NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_GeneralIdentifier(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 GeneralIdentifier_choice, hf_index, ett_p22_GeneralIdentifier,
                                 NULL);

  return offset;
}


static const ber_sequence_t T_user_visible_string_sequence_of[1] = {
  { &hf_p22_user_visible_string_item, BER_CLASS_UNI, BER_UNI_TAG_GraphicString, BER_FLAGS_NOOWNTAG, dissect_p22_GraphicString },
};

static unsigned
dissect_p22_T_user_visible_string(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      T_user_visible_string_sequence_of, hf_index, ett_p22_T_user_visible_string);

  return offset;
}


static const ber_sequence_t EnvironmentParameter_sequence[] = {
  { &hf_p22_application_reference, BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_GeneralIdentifier },
  { &hf_p22_machine         , BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_GeneralIdentifier },
  { &hf_p22_operating_system, BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_OBJECT_IDENTIFIER },
  { &hf_p22_user_visible_string, BER_CLASS_CON, 3, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_T_user_visible_string },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_EnvironmentParameter(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   EnvironmentParameter_sequence, hf_index, ett_p22_EnvironmentParameter);

  return offset;
}



static unsigned
dissect_p22_T_compression_algorithm_id(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
    offset = dissect_ber_object_identifier_str(implicit_tag, actx, tree, tvb, offset, hf_index, &actx->external.direct_reference);


  return offset;
}



static unsigned
dissect_p22_T_compression_algorithm_param(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  // CompressionParameter/compression-algorithm-param -> CompressionParameter/compression-algorithm-param
  increment_dissection_depth_by_n(actx->pinfo, 1);
/* XXX: Not implemented yet */


  decrement_dissection_depth_by_n(actx->pinfo, 1);
  return offset;
}


static const ber_sequence_t CompressionParameter_sequence[] = {
  { &hf_p22_compression_algorithm_id, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_p22_T_compression_algorithm_id },
  { &hf_p22_compression_algorithm_param, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_p22_T_compression_algorithm_param },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_CompressionParameter(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   CompressionParameter_sequence, hf_index, ett_p22_CompressionParameter);

  return offset;
}



static unsigned
dissect_p22_Account(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_restricted_string(implicit_tag, BER_UNI_TAG_GraphicString,
                                            actx, tree, tvb, offset, hf_index,
                                            NULL);

  return offset;
}


static const value_string p22_Account_Attribute_vals[] = {
  {   0, "no-value-available" },
  {   1, "actual-values" },
  { 0, NULL }
};

static const ber_choice_t Account_Attribute_choice[] = {
  {   0, &hf_p22_no_value_available, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_p22_NULL },
  {   1, &hf_p22_account_actual_values, BER_CLASS_UNI, BER_UNI_TAG_GraphicString, BER_FLAGS_NOOWNTAG, dissect_p22_Account },
  { 0, NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_Account_Attribute(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 Account_Attribute_choice, hf_index, ett_p22_Account_Attribute,
                                 NULL);

  return offset;
}



static unsigned
dissect_p22_User_Identity(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_restricted_string(implicit_tag, BER_UNI_TAG_GraphicString,
                                            actx, tree, tvb, offset, hf_index,
                                            NULL);

  return offset;
}


static const value_string p22_User_Identity_Attribute_vals[] = {
  {   0, "no-value-available" },
  {   1, "actual-values" },
  { 0, NULL }
};

static const ber_choice_t User_Identity_Attribute_choice[] = {
  {   0, &hf_p22_no_value_available, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_p22_NULL },
  {   1, &hf_p22_identity_actual_values, BER_CLASS_UNI, BER_UNI_TAG_GraphicString, BER_FLAGS_NOOWNTAG, dissect_p22_User_Identity },
  { 0, NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_User_Identity_Attribute(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 User_Identity_Attribute_choice, hf_index, ett_p22_User_Identity_Attribute,
                                 NULL);

  return offset;
}


static int * const Access_Request_bits[] = {
  &hf_p22_Access_Request_read,
  &hf_p22_Access_Request_insert,
  &hf_p22_Access_Request_replace,
  &hf_p22_Access_Request_extend,
  &hf_p22_Access_Request_erase,
  &hf_p22_Access_Request_read_attribute,
  &hf_p22_Access_Request_change_attribute,
  &hf_p22_Access_Request_delete_object,
  NULL
};

static unsigned
dissect_p22_Access_Request(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_bitstring(implicit_tag, actx, tree, tvb, offset,
                                    Access_Request_bits, 8, hf_index, ett_p22_Access_Request,
                                    NULL);

  return offset;
}


static const value_string p22_Password_vals[] = {
  {   0, "graphic-string" },
  {   1, "octet-string" },
  { 0, NULL }
};

static const ber_choice_t Password_choice[] = {
  {   0, &hf_p22_graphic_string  , BER_CLASS_UNI, BER_UNI_TAG_GraphicString, BER_FLAGS_NOOWNTAG, dissect_p22_GraphicString },
  {   1, &hf_p22_octet_string    , BER_CLASS_UNI, BER_UNI_TAG_OCTETSTRING, BER_FLAGS_NOOWNTAG, dissect_p22_OCTET_STRING },
  { 0, NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_Password(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 Password_choice, hf_index, ett_p22_Password,
                                 NULL);

  return offset;
}


static const ber_sequence_t Pass_Passwords_sequence_of[1] = {
  { &hf_p22_Pass_Passwords_item, BER_CLASS_ANY/*choice*/, -1/*choice*/, BER_FLAGS_NOOWNTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_Password },
};

static unsigned
dissect_p22_Pass_Passwords(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      Pass_Passwords_sequence_of, hf_index, ett_p22_Pass_Passwords);

  return offset;
}


static const ber_sequence_t Access_Passwords_sequence[] = {
  { &hf_p22_read_password   , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_Password },
  { &hf_p22_insert_password , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_Password },
  { &hf_p22_replace_password, BER_CLASS_CON, 2, BER_FLAGS_IMPLTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_Password },
  { &hf_p22_extend_password , BER_CLASS_CON, 3, BER_FLAGS_IMPLTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_Password },
  { &hf_p22_erase_password  , BER_CLASS_CON, 4, BER_FLAGS_IMPLTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_Password },
  { &hf_p22_read_attribute_password, BER_CLASS_CON, 5, BER_FLAGS_IMPLTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_Password },
  { &hf_p22_change_attribute_password, BER_CLASS_CON, 6, BER_FLAGS_IMPLTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_Password },
  { &hf_p22_delete_password , BER_CLASS_CON, 7, BER_FLAGS_IMPLTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_Password },
  { &hf_p22_pass_passwords  , BER_CLASS_CON, 8, BER_FLAGS_IMPLTAG, dissect_p22_Pass_Passwords },
  { &hf_p22_link_password   , BER_CLASS_CON, 9, BER_FLAGS_IMPLTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_Password },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_Access_Passwords(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   Access_Passwords_sequence, hf_index, ett_p22_Access_Passwords);

  return offset;
}


static const ber_sequence_t Application_Entity_Title_sequence[] = {
  { &hf_p22_ap_title        , BER_CLASS_ANY/*choice*/, -1/*choice*/, BER_FLAGS_NOOWNTAG, dissect_acse_AP_title },
  { &hf_p22_ae_qualifier    , BER_CLASS_ANY/*choice*/, -1/*choice*/, BER_FLAGS_NOOWNTAG, dissect_acse_AE_qualifier },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_Application_Entity_Title(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   Application_Entity_Title_sequence, hf_index, ett_p22_Application_Entity_Title);

  return offset;
}


static const ber_sequence_t Access_Control_Element_sequence[] = {
  { &hf_p22_action_list     , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_p22_Access_Request },
  { &hf_p22_concurrency_access, BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_ftam_Concurrency_Access },
  { &hf_p22_identity        , BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_User_Identity },
  { &hf_p22_passwords       , BER_CLASS_CON, 3, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_Access_Passwords },
  { &hf_p22_location        , BER_CLASS_CON, 4, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_Application_Entity_Title },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_Access_Control_Element(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   Access_Control_Element_sequence, hf_index, ett_p22_Access_Control_Element);

  return offset;
}


static const ber_sequence_t SET_OF_Access_Control_Element_set_of[1] = {
  { &hf_p22_actual_values_item, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_p22_Access_Control_Element },
};

static unsigned
dissect_p22_SET_OF_Access_Control_Element(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set_of(implicit_tag, actx, tree, tvb, offset,
                                 SET_OF_Access_Control_Element_set_of, hf_index, ett_p22_SET_OF_Access_Control_Element);

  return offset;
}


static const value_string p22_Access_Control_Attribute_vals[] = {
  {   0, "no-value-available" },
  {   1, "actual-values" },
  { 0, NULL }
};

static const ber_choice_t Access_Control_Attribute_choice[] = {
  {   0, &hf_p22_no_value_available, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_p22_NULL },
  {   1, &hf_p22_actual_values   , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_p22_SET_OF_Access_Control_Element },
  { 0, NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_Access_Control_Attribute(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 Access_Control_Attribute_choice, hf_index, ett_p22_Access_Control_Attribute,
                                 NULL);

  return offset;
}


static const ber_sequence_t FileAttributes_sequence[] = {
  { &hf_p22_pathname        , BER_CLASS_ANY/*choice*/, -1/*choice*/, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_Pathname_Attribute },
  { &hf_p22_permitted_actions, BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_ftam_Permitted_Actions_Attribute },
  { &hf_p22_storage_account , BER_CLASS_CON, 3, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_Account_Attribute },
  { &hf_p22_date_and_time_of_creation, BER_CLASS_CON, 4, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_ftam_Date_and_Time_Attribute },
  { &hf_p22_date_and_time_of_last_modification, BER_CLASS_CON, 5, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_ftam_Date_and_Time_Attribute },
  { &hf_p22_date_and_time_of_last_read_access, BER_CLASS_CON, 6, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_ftam_Date_and_Time_Attribute },
  { &hf_p22_date_and_time_of_last_attribute_modification, BER_CLASS_CON, 7, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_ftam_Date_and_Time_Attribute },
  { &hf_p22_identity_of_creator, BER_CLASS_CON, 8, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_User_Identity_Attribute },
  { &hf_p22_identity_of_last_modifier, BER_CLASS_CON, 9, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_User_Identity_Attribute },
  { &hf_p22_identity_of_last_reader, BER_CLASS_CON, 10, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_User_Identity_Attribute },
  { &hf_p22_identity_of_last_attribute_modifier, BER_CLASS_CON, 11, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_User_Identity_Attribute },
  { &hf_p22_object_availability, BER_CLASS_CON, 12, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_ftam_Object_Availability_Attribute },
  { &hf_p22_object_size     , BER_CLASS_CON, 13, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_ftam_Object_Size_Attribute },
  { &hf_p22_future_object_size, BER_CLASS_CON, 14, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_ftam_Object_Size_Attribute },
  { &hf_p22_access_control  , BER_CLASS_CON, 15, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_Access_Control_Attribute },
  { &hf_p22_legal_qualifications, BER_CLASS_CON, 16, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_ftam_Legal_Qualification_Attribute },
  { &hf_p22_private_use     , BER_CLASS_CON, 17, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_ftam_Private_Use_Attribute },
  { &hf_p22_attribute_extensions, BER_CLASS_CON, 22, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_ftam_Attribute_Extensions },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_FileAttributes(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   FileAttributes_sequence, hf_index, ett_p22_FileAttributes);

  return offset;
}


static const ber_sequence_t FileTransferParameters_sequence[] = {
  { &hf_p22_related_stored_file, BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_RelatedStoredFile },
  { &hf_p22_contents_type   , BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_ContentsTypeParameter },
  { &hf_p22_environment     , BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_EnvironmentParameter },
  { &hf_p22_compression     , BER_CLASS_CON, 3, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_CompressionParameter },
  { &hf_p22_file_attributes , BER_CLASS_CON, 4, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_FileAttributes },
  { &hf_p22_extensions      , BER_CLASS_CON, 5, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_ExtensionsField },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_FileTransferParameters(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   FileTransferParameters_sequence, hf_index, ett_p22_FileTransferParameters);

  return offset;
}



static unsigned
dissect_p22_EXTERNAL(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_external_type(implicit_tag, tree, tvb, offset, actx, hf_index, NULL);

  return offset;
}


static const ber_sequence_t FileTransferData_sequence_of[1] = {
  { &hf_p22_FileTransferData_item, BER_CLASS_UNI, BER_UNI_TAG_EXTERNAL, BER_FLAGS_NOOWNTAG, dissect_p22_EXTERNAL },
};

static unsigned
dissect_p22_FileTransferData(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      FileTransferData_sequence_of, hf_index, ett_p22_FileTransferData);

  return offset;
}



static unsigned
dissect_p22_IA5String(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_restricted_string(implicit_tag, BER_UNI_TAG_IA5String,
                                            actx, tree, tvb, offset, hf_index,
                                            NULL);

  return offset;
}


static const ber_sequence_t VoiceParameters_sequence[] = {
  { &hf_p22_voice_message_duration, BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_INTEGER },
  { &hf_p22_voice_encoding_type, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_p22_OBJECT_IDENTIFIER },
  { &hf_p22_supplementary_information, BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_IA5String },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_VoiceParameters(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   VoiceParameters_sequence, hf_index, ett_p22_VoiceParameters);

  return offset;
}



static unsigned
dissect_p22_VoiceData(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_octet_string(implicit_tag, actx, tree, tvb, offset, hf_index,
                                       NULL);

  return offset;
}


static const ber_sequence_t SubmissionProof_set[] = {
  { &hf_p22_proof_of_submission, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_p1_ProofOfSubmission },
  { &hf_p22_originating_MTA_certificate, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_p1_OriginatingMTACertificate },
  { &hf_p22_message_submission_envelope, BER_CLASS_UNI, BER_UNI_TAG_SET, BER_FLAGS_NOOWNTAG, dissect_p1_MessageSubmissionEnvelope },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_SubmissionProof(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set(implicit_tag, actx, tree, tvb, offset,
                              SubmissionProof_set, hf_index, ett_p22_SubmissionProof);

  return offset;
}


static const ber_sequence_t ForwardedContentParameters_set[] = {
  { &hf_p22_delivery_time   , BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p1_MessageDeliveryTime },
  { &hf_p22_delivery_envelope, BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p1_OtherMessageDeliveryFields },
  { &hf_p22_mts_identifier  , BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p1_MessageDeliveryIdentifier },
  { &hf_p22_submission_proof, BER_CLASS_CON, 3, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_SubmissionProof },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_ForwardedContentParameters(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set(implicit_tag, actx, tree, tvb, offset,
                              ForwardedContentParameters_set, hf_index, ett_p22_ForwardedContentParameters);

  return offset;
}


static const value_string p22_IPMEntryType_vals[] = {
  {   0, "ipm" },
  {   1, "rn" },
  {   2, "nrn" },
  {   3, "on" },
  { 0, NULL }
};


static unsigned
dissect_p22_IPMEntryType(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                  NULL);

  return offset;
}


static const ber_sequence_t MessageBodyPartSynopsis_sequence[] = {
  { &hf_p22_number          , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_p7_SequenceNumber },
  { &hf_p22_synopsis        , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_p22_IPMSynopsis },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_MessageBodyPartSynopsis(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   MessageBodyPartSynopsis_sequence, hf_index, ett_p22_MessageBodyPartSynopsis);

  return offset;
}


static const ber_sequence_t NonMessageBodyPartSynopsis_sequence[] = {
  { &hf_p22_bp_type         , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_p22_OBJECT_IDENTIFIER },
  { &hf_p22_bp_parameters   , BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_INSTANCE_OF },
  { &hf_p22_size            , BER_CLASS_CON, 2, BER_FLAGS_IMPLTAG, dissect_p22_INTEGER },
  { &hf_p22_processed       , BER_CLASS_CON, 3, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_BOOLEAN },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_NonMessageBodyPartSynopsis(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   NonMessageBodyPartSynopsis_sequence, hf_index, ett_p22_NonMessageBodyPartSynopsis);

  return offset;
}


static const value_string p22_BodyPartSynopsis_vals[] = {
  {   0, "message" },
  {   1, "non-message" },
  { 0, NULL }
};

static const ber_choice_t BodyPartSynopsis_choice[] = {
  {   0, &hf_p22_message_synopsis, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_p22_MessageBodyPartSynopsis },
  {   1, &hf_p22_non_message     , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_p22_NonMessageBodyPartSynopsis },
  { 0, NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_BodyPartSynopsis(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 BodyPartSynopsis_choice, hf_index, ett_p22_BodyPartSynopsis,
                                 NULL);

  return offset;
}


static const ber_sequence_t IPMSynopsis_sequence_of[1] = {
  { &hf_p22_IPMSynopsis_item, BER_CLASS_ANY/*choice*/, -1/*choice*/, BER_FLAGS_NOOWNTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_BodyPartSynopsis },
};

static unsigned
dissect_p22_IPMSynopsis(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  // IPMSynopsis -> BodyPartSynopsis -> MessageBodyPartSynopsis -> IPMSynopsis
  increment_dissection_depth_by_n(actx->pinfo, 3);
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      IPMSynopsis_sequence_of, hf_index, ett_p22_IPMSynopsis);

  decrement_dissection_depth_by_n(actx->pinfo, 3);
  return offset;
}


static const ber_sequence_t BodyPartDescriptor_sequence[] = {
  { &hf_p22_data            , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_p22_OBJECT_IDENTIFIER },
  { &hf_p22_parameters      , BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_OBJECT_IDENTIFIER },
  { &hf_p22_this_child_entry, BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p7_SequenceNumber },
  { &hf_p22_position        , BER_CLASS_CON, 3, BER_FLAGS_IMPLTAG, dissect_p22_INTEGER },
  { &hf_p22_size            , BER_CLASS_CON, 4, BER_FLAGS_IMPLTAG, dissect_p22_INTEGER },
  { &hf_p22_processed       , BER_CLASS_CON, 5, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_BOOLEAN },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_BodyPartDescriptor(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset,
                                   BodyPartDescriptor_sequence, hf_index, ett_p22_BodyPartDescriptor);

  return offset;
}


static const ber_sequence_t BodyPartSignatureVerification_item_set[] = {
  { &hf_p22_body_part_sequence_number, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_p22_BodyPartNumber },
  { &hf_p22_body_part_signature_status, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_p7_SignatureStatus },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_BodyPartSignatureVerification_item(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set(implicit_tag, actx, tree, tvb, offset,
                              BodyPartSignatureVerification_item_set, hf_index, ett_p22_BodyPartSignatureVerification_item);

  return offset;
}


static const ber_sequence_t BodyPartSignatureVerification_set_of[1] = {
  { &hf_p22_BodyPartSignatureVerification_item, BER_CLASS_UNI, BER_UNI_TAG_SET, BER_FLAGS_NOOWNTAG, dissect_p22_BodyPartSignatureVerification_item },
};

static unsigned
dissect_p22_BodyPartSignatureVerification(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set_of(implicit_tag, actx, tree, tvb, offset,
                                 BodyPartSignatureVerification_set_of, hf_index, ett_p22_BodyPartSignatureVerification);

  return offset;
}


static const ber_sequence_t SET_OF_SequenceNumber_set_of[1] = {
  { &hf_p22_stored_item     , BER_CLASS_UNI, BER_UNI_TAG_INTEGER, BER_FLAGS_NOOWNTAG, dissect_p7_SequenceNumber },
};

static unsigned
dissect_p22_SET_OF_SequenceNumber(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set_of(implicit_tag, actx, tree, tvb, offset,
                                 SET_OF_SequenceNumber_set_of, hf_index, ett_p22_SET_OF_SequenceNumber);

  return offset;
}


static const value_string p22_IPMLocation_vals[] = {
  {   0, "stored" },
  {   1, "absent" },
  { 0, NULL }
};

static const ber_choice_t IPMLocation_choice[] = {
  {   0, &hf_p22_stored          , BER_CLASS_UNI, BER_UNI_TAG_SET, BER_FLAGS_NOOWNTAG, dissect_p22_SET_OF_SequenceNumber },
  {   1, &hf_p22_absent          , BER_CLASS_UNI, BER_UNI_TAG_NULL, BER_FLAGS_NOOWNTAG, dissect_p22_NULL },
  { 0, NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_IPMLocation(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 IPMLocation_choice, hf_index, ett_p22_IPMLocation,
                                 NULL);

  return offset;
}


static const value_string p22_DeliveredReplyStatus_vals[] = {
  {   0, "no-reply-requested" },
  {   1, "reply-outstanding" },
  {   2, "reply-received" },
  { 0, NULL }
};


static unsigned
dissect_p22_DeliveredReplyStatus(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const ber_sequence_t SEQUENCE_OF_SequenceNumber_sequence_of[1] = {
  { &hf_p22_received_replies_item, BER_CLASS_UNI, BER_UNI_TAG_INTEGER, BER_FLAGS_NOOWNTAG, dissect_p7_SequenceNumber },
};

static unsigned
dissect_p22_SEQUENCE_OF_SequenceNumber(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_sequence_of(implicit_tag, actx, tree, tvb, offset,
                                      SEQUENCE_OF_SequenceNumber_sequence_of, hf_index, ett_p22_SEQUENCE_OF_SequenceNumber);

  return offset;
}


static const value_string p22_CorrelatedDeliveredReplies_vals[] = {
  {   0, "no-reply-received" },
  {   1, "received-replies" },
  { 0, NULL }
};

static const ber_choice_t CorrelatedDeliveredReplies_choice[] = {
  {   0, &hf_p22_no_reply_received, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_p22_NULL },
  {   1, &hf_p22_received_replies, BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_p22_SEQUENCE_OF_SequenceNumber },
  { 0, NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_CorrelatedDeliveredReplies(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 CorrelatedDeliveredReplies_choice, hf_index, ett_p22_CorrelatedDeliveredReplies,
                                 NULL);

  return offset;
}


static const value_string p22_DeliveredIPNStatus_vals[] = {
  {   0, "no-ipn-requested" },
  {   3, "an-requested" },
  {   5, "nrn-requested" },
  {  10, "rn-requested" },
  {  13, "an-received" },
  {  15, "ipm-auto-forwarded" },
  {  20, "ipm-discarded" },
  {  25, "rn-received" },
  { 0, NULL }
};


static unsigned
dissect_p22_DeliveredIPNStatus(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const value_string p22_CorrelatedDeliveredIPNs_vals[] = {
  {   0, "no-ipn-received" },
  {   1, "ipns-received" },
  { 0, NULL }
};

static const ber_choice_t CorrelatedDeliveredIPNs_choice[] = {
  {   0, &hf_p22_no_ipn_received , BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_p22_NULL },
  {   1, &hf_p22_ipns_received   , BER_CLASS_CON, 1, BER_FLAGS_IMPLTAG, dissect_p22_SEQUENCE_OF_SequenceNumber },
  { 0, NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_CorrelatedDeliveredIPNs(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 CorrelatedDeliveredIPNs_choice, hf_index, ett_p22_CorrelatedDeliveredIPNs,
                                 NULL);

  return offset;
}


static const value_string p22_SubmittedReplyStatus_vals[] = {
  {   0, "no-reply-requested" },
  {   1, "no-reply-intended" },
  {   2, "reply-pending" },
  {   3, "reply-sent" },
  { 0, NULL }
};


static unsigned
dissect_p22_SubmittedReplyStatus(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const value_string p22_SubmittedIPNStatus_vals[] = {
  {   0, "no-ipn-requested" },
  {   5, "nrn-requested" },
  {  10, "nrn-with-ipm-return-requested" },
  {  15, "rn-requested" },
  {  20, "rn-with-ipm-return-requested" },
  {  25, "ipm-auto-forwarded" },
  {  30, "ipm-discarded" },
  {  35, "rn-sent" },
  { 0, NULL }
};


static unsigned
dissect_p22_SubmittedIPNStatus(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const value_string p22_RecipientCategory_vals[] = {
  {   0, "primary-recipient" },
  {   1, "copy-recipient" },
  {   2, "blind-copy-recipient" },
  {   3, "category-unknown" },
  {   4, "circulation-list" },
  { 0, NULL }
};


static unsigned
dissect_p22_RecipientCategory(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static int * const RecipientSecurityRequest_bits[] = {
  &hf_p22_RecipientSecurityRequest_content_non_repudiation,
  &hf_p22_RecipientSecurityRequest_content_proof,
  &hf_p22_RecipientSecurityRequest_ipn_non_repudiation,
  &hf_p22_RecipientSecurityRequest_ipn_proof,
  NULL
};

static unsigned
dissect_p22_RecipientSecurityRequest(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_bitstring(implicit_tag, actx, tree, tvb, offset,
                                    RecipientSecurityRequest_bits, 4, hf_index, ett_p22_RecipientSecurityRequest,
                                    NULL);

  return offset;
}



static unsigned
dissect_p22_OriginalContent(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p1_Content(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}



static unsigned
dissect_p22_OriginalContentIntegrityCheck(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p1_ContentIntegrityCheck(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}



static unsigned
dissect_p22_OriginalMessageOriginAuthenticationCheck(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p1_MessageOriginAuthenticationCheck(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}



static unsigned
dissect_p22_OriginalMessageToken(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_p1_MessageToken(implicit_tag, tvb, offset, actx, tree, hf_index);

  return offset;
}


static const ber_sequence_t T_original_security_arguments_set[] = {
  { &hf_p22_original_content_integrity_check, BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_OriginalContentIntegrityCheck },
  { &hf_p22_original_message_origin_authentication_check, BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_OriginalMessageOriginAuthenticationCheck },
  { &hf_p22_original_message_token, BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p22_OriginalMessageToken },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_T_original_security_arguments(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set(implicit_tag, actx, tree, tvb, offset,
                              T_original_security_arguments_set, hf_index, ett_p22_T_original_security_arguments);

  return offset;
}


static const value_string p22_T_content_or_arguments_vals[] = {
  {   0, "original-content" },
  {   1, "original-security-arguments" },
  { 0, NULL }
};

static const ber_choice_t T_content_or_arguments_choice[] = {
  {   0, &hf_p22_original_content, BER_CLASS_UNI, BER_UNI_TAG_OCTETSTRING, BER_FLAGS_NOOWNTAG, dissect_p22_OriginalContent },
  {   1, &hf_p22_original_security_arguments, BER_CLASS_UNI, BER_UNI_TAG_SET, BER_FLAGS_NOOWNTAG, dissect_p22_T_original_security_arguments },
  { 0, NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_T_content_or_arguments(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 T_content_or_arguments_choice, hf_index, ett_p22_T_content_or_arguments,
                                 NULL);

  return offset;
}


static const value_string p22_SecurityDiagnosticCode_vals[] = {
  {   0, "integrity-failure-on-subject-message" },
  {   1, "integrity-failure-on-forwarded-message" },
  {   2, "moac-failure-on-subject-message" },
  {   3, "unsupported-security-policy" },
  {   4, "unsupported-algorithm-identifier" },
  {   5, "decryption-failed" },
  {   6, "token-error" },
  {   7, "unable-to-sign-notification" },
  {   8, "unable-to-sign-message-receipt" },
  {   9, "authentication-failure-on-subject-message" },
  {  10, "security-context-failure-message" },
  {  11, "message-sequence-failure" },
  {  12, "message-security-labelling-failure" },
  {  13, "repudiation-failure-of-message" },
  {  14, "failure-of-proof-of-message" },
  {  15, "signature-key-unobtainable" },
  {  16, "decryption-key-unobtainable" },
  {  17, "key-failure" },
  {  18, "unsupported-request-for-security-service" },
  {  19, "inconsistent-request-for-security-service" },
  {  20, "ipn-non-repudiation-provided-instead-of-content-proof" },
  {  21, "token-decryption-failed" },
  {  22, "double-enveloping-message-restoring-failure" },
  {  23, "unauthorised-dl-member" },
  {  24, "reception-security-failure" },
  {  25, "unsuitable-alternate-recipient" },
  {  26, "security-services-refusal" },
  {  27, "unauthorised-recipient" },
  {  28, "unknown-certification-authority-name" },
  {  29, "unknown-dl-name" },
  {  30, "unknown-originator-name" },
  {  31, "unknown-recipient-name" },
  {  32, "security-policy-violation" },
  { 0, NULL }
};


static unsigned
dissect_p22_SecurityDiagnosticCode(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_integer(implicit_tag, actx, tree, tvb, offset, hf_index,
                                                NULL);

  return offset;
}


static const ber_sequence_t IpnSecurityResponse_set[] = {
  { &hf_p22_content_or_arguments, BER_CLASS_ANY/*choice*/, -1/*choice*/, BER_FLAGS_NOOWNTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_T_content_or_arguments },
  { &hf_p22_security_diagnostic_code, BER_CLASS_UNI, BER_UNI_TAG_INTEGER, BER_FLAGS_OPTIONAL|BER_FLAGS_NOOWNTAG, dissect_p22_SecurityDiagnosticCode },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_IpnSecurityResponse(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set(implicit_tag, actx, tree, tvb, offset,
                              IpnSecurityResponse_set, hf_index, ett_p22_IpnSecurityResponse);

  return offset;
}


static const ber_sequence_t EncryptionToken_set[] = {
  { &hf_p22_encryption_algorithm_identifier, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_x509af_AlgorithmIdentifier },
  { &hf_p22_encrypted_key   , BER_CLASS_UNI, BER_UNI_TAG_BITSTRING, BER_FLAGS_NOOWNTAG, dissect_p22_BIT_STRING },
  { &hf_p22_recipient_certificate_selector, BER_CLASS_CON, 0, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_x509ce_CertificateAssertion },
  { &hf_p22_recipient_certificate, BER_CLASS_CON, 1, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_x509af_Certificates },
  { &hf_p22_originator_certificate_selector, BER_CLASS_CON, 2, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_x509ce_CertificateAssertion },
  { &hf_p22_originator_certificates, BER_CLASS_CON, 3, BER_FLAGS_OPTIONAL|BER_FLAGS_IMPLTAG, dissect_p1_ExtendedCertificates },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_EncryptionToken(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set(implicit_tag, actx, tree, tvb, offset,
                              EncryptionToken_set, hf_index, ett_p22_EncryptionToken);

  return offset;
}


static const value_string p22_T_body_part_choice_vals[] = {
  {   0, "encryption-token" },
  {   1, "message-or-content-body-part" },
  { 0, NULL }
};

static const ber_choice_t T_body_part_choice_choice[] = {
  {   0, &hf_p22_encryption_token, BER_CLASS_UNI, BER_UNI_TAG_SET, BER_FLAGS_NOOWNTAG, dissect_p22_EncryptionToken },
  {   1, &hf_p22_message_or_content_body_part, BER_CLASS_CON, 0, BER_FLAGS_IMPLTAG, dissect_p22_BodyPartTokens },
  { 0, NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_T_body_part_choice(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 T_body_part_choice_choice, hf_index, ett_p22_T_body_part_choice,
                                 NULL);

  return offset;
}


static const ber_sequence_t BodyPartTokens_item_set[] = {
  { &hf_p22_body_part_number, BER_CLASS_UNI, BER_UNI_TAG_INTEGER, BER_FLAGS_NOOWNTAG, dissect_p22_BodyPartNumber },
  { &hf_p22_body_part_choice, BER_CLASS_ANY/*choice*/, -1/*choice*/, BER_FLAGS_NOOWNTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_T_body_part_choice },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_BodyPartTokens_item(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set(implicit_tag, actx, tree, tvb, offset,
                              BodyPartTokens_item_set, hf_index, ett_p22_BodyPartTokens_item);

  return offset;
}


static const ber_sequence_t BodyPartTokens_set_of[1] = {
  { &hf_p22_BodyPartTokens_item, BER_CLASS_UNI, BER_UNI_TAG_SET, BER_FLAGS_NOOWNTAG, dissect_p22_BodyPartTokens_item },
};

static unsigned
dissect_p22_BodyPartTokens(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  // BodyPartTokens -> BodyPartTokens/_item -> BodyPartTokens/_item/body-part-choice -> BodyPartTokens
  increment_dissection_depth_by_n(actx->pinfo, 3);
  offset = dissect_ber_set_of(implicit_tag, actx, tree, tvb, offset,
                                 BodyPartTokens_set_of, hf_index, ett_p22_BodyPartTokens);

  decrement_dissection_depth_by_n(actx->pinfo, 3);
  return offset;
}


static const value_string p22_T_body_part_token_choice_vals[] = {
  {   0, "forwarding-token" },
  {   1, "message-or-content-body-part" },
  { 0, NULL }
};

static const ber_choice_t T_body_part_token_choice_choice[] = {
  {   0, &hf_p22_forwarding_token, BER_CLASS_UNI, BER_UNI_TAG_SEQUENCE, BER_FLAGS_NOOWNTAG, dissect_p1_MessageToken },
  {   1, &hf_p22_forwarded_content_token, BER_CLASS_UNI, BER_UNI_TAG_SET, BER_FLAGS_NOOWNTAG, dissect_p22_ForwardedContentToken },
  { 0, NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_T_body_part_token_choice(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_choice(actx, tree, tvb, offset,
                                 T_body_part_token_choice_choice, hf_index, ett_p22_T_body_part_token_choice,
                                 NULL);

  return offset;
}


static const ber_sequence_t ForwardedContentToken_item_set[] = {
  { &hf_p22_body_part_number, BER_CLASS_UNI, BER_UNI_TAG_INTEGER, BER_FLAGS_NOOWNTAG, dissect_p22_BodyPartNumber },
  { &hf_p22_body_part_token_choice, BER_CLASS_ANY/*choice*/, -1/*choice*/, BER_FLAGS_NOOWNTAG|BER_FLAGS_NOTCHKTAG, dissect_p22_T_body_part_token_choice },
  { NULL, 0, 0, 0, NULL }
};

static unsigned
dissect_p22_ForwardedContentToken_item(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  offset = dissect_ber_set(implicit_tag, actx, tree, tvb, offset,
                              ForwardedContentToken_item_set, hf_index, ett_p22_ForwardedContentToken_item);

  return offset;
}


static const ber_sequence_t ForwardedContentToken_set_of[1] = {
  { &hf_p22_ForwardedContentToken_item, BER_CLASS_UNI, BER_UNI_TAG_SET, BER_FLAGS_NOOWNTAG, dissect_p22_ForwardedContentToken_item },
};

static unsigned
dissect_p22_ForwardedContentToken(bool implicit_tag _U_, tvbuff_t *tvb _U_, unsigned offset _U_, asn1_ctx_t *actx _U_, proto_tree *tree _U_, int hf_index _U_) {
  // ForwardedContentToken -> ForwardedContentToken/_item -> ForwardedContentToken/_item/body-part-choice -> ForwardedContentToken
  increment_dissection_depth_by_n(actx->pinfo, 3);
  offset = dissect_ber_set_of(implicit_tag, actx, tree, tvb, offset,
                                 ForwardedContentToken_set_of, hf_index, ett_p22_ForwardedContentToken);

  decrement_dissection_depth_by_n(actx->pinfo, 3);
  return offset;
}

/*--- PDUs ---*/

static int dissect_InformationObject_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_InformationObject(false, tvb, offset, &asn1_ctx, tree, hf_p22_InformationObject_PDU);
  return offset;
}
static int dissect_Heading_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_Heading(false, tvb, offset, &asn1_ctx, tree, hf_p22_Heading_PDU);
  return offset;
}
static int dissect_ORDescriptor_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_ORDescriptor(false, tvb, offset, &asn1_ctx, tree, hf_p22_ORDescriptor_PDU);
  return offset;
}
static int dissect_ThisIPMField_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_ThisIPMField(false, tvb, offset, &asn1_ctx, tree, hf_p22_ThisIPMField_PDU);
  return offset;
}
static int dissect_OriginatorField_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_OriginatorField(false, tvb, offset, &asn1_ctx, tree, hf_p22_OriginatorField_PDU);
  return offset;
}
static int dissect_AuthorizingUsersSubfield_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_AuthorizingUsersSubfield(false, tvb, offset, &asn1_ctx, tree, hf_p22_AuthorizingUsersSubfield_PDU);
  return offset;
}
static int dissect_PrimaryRecipientsSubfield_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_PrimaryRecipientsSubfield(false, tvb, offset, &asn1_ctx, tree, hf_p22_PrimaryRecipientsSubfield_PDU);
  return offset;
}
static int dissect_CopyRecipientsSubfield_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_CopyRecipientsSubfield(false, tvb, offset, &asn1_ctx, tree, hf_p22_CopyRecipientsSubfield_PDU);
  return offset;
}
static int dissect_BlindCopyRecipientsSubfield_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_BlindCopyRecipientsSubfield(false, tvb, offset, &asn1_ctx, tree, hf_p22_BlindCopyRecipientsSubfield_PDU);
  return offset;
}
static int dissect_RepliedToIPMField_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_RepliedToIPMField(false, tvb, offset, &asn1_ctx, tree, hf_p22_RepliedToIPMField_PDU);
  return offset;
}
static int dissect_ObsoletedIPMsSubfield_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_ObsoletedIPMsSubfield(false, tvb, offset, &asn1_ctx, tree, hf_p22_ObsoletedIPMsSubfield_PDU);
  return offset;
}
static int dissect_RelatedIPMsSubfield_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_RelatedIPMsSubfield(false, tvb, offset, &asn1_ctx, tree, hf_p22_RelatedIPMsSubfield_PDU);
  return offset;
}
static int dissect_SubjectField_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_SubjectField(false, tvb, offset, &asn1_ctx, tree, hf_p22_SubjectField_PDU);
  return offset;
}
static int dissect_ExpiryTimeField_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_ExpiryTimeField(false, tvb, offset, &asn1_ctx, tree, hf_p22_ExpiryTimeField_PDU);
  return offset;
}
static int dissect_ReplyTimeField_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_ReplyTimeField(false, tvb, offset, &asn1_ctx, tree, hf_p22_ReplyTimeField_PDU);
  return offset;
}
static int dissect_ReplyRecipientsSubfield_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_ReplyRecipientsSubfield(false, tvb, offset, &asn1_ctx, tree, hf_p22_ReplyRecipientsSubfield_PDU);
  return offset;
}
static int dissect_ImportanceField_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_ImportanceField(false, tvb, offset, &asn1_ctx, tree, hf_p22_ImportanceField_PDU);
  return offset;
}
static int dissect_SensitivityField_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_SensitivityField(false, tvb, offset, &asn1_ctx, tree, hf_p22_SensitivityField_PDU);
  return offset;
}
static int dissect_AutoForwardedField_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_AutoForwardedField(false, tvb, offset, &asn1_ctx, tree, hf_p22_AutoForwardedField_PDU);
  return offset;
}
static int dissect_Body_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_Body(false, tvb, offset, &asn1_ctx, tree, hf_p22_Body_PDU);
  return offset;
}
static int dissect_IA5TextParameters_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_IA5TextParameters(false, tvb, offset, &asn1_ctx, tree, hf_p22_IA5TextParameters_PDU);
  return offset;
}
static int dissect_IA5TextData_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_IA5TextData(false, tvb, offset, &asn1_ctx, tree, hf_p22_IA5TextData_PDU);
  return offset;
}
static int dissect_G3FacsimileParameters_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_G3FacsimileParameters(false, tvb, offset, &asn1_ctx, tree, hf_p22_G3FacsimileParameters_PDU);
  return offset;
}
static int dissect_G3FacsimileData_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_G3FacsimileData(false, tvb, offset, &asn1_ctx, tree, hf_p22_G3FacsimileData_PDU);
  return offset;
}
static int dissect_G4Class1BodyPart_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_G4Class1BodyPart(false, tvb, offset, &asn1_ctx, tree, hf_p22_G4Class1BodyPart_PDU);
  return offset;
}
static int dissect_MixedModeBodyPart_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_MixedModeBodyPart(false, tvb, offset, &asn1_ctx, tree, hf_p22_MixedModeBodyPart_PDU);
  return offset;
}
static int dissect_TeletexParameters_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_TeletexParameters(false, tvb, offset, &asn1_ctx, tree, hf_p22_TeletexParameters_PDU);
  return offset;
}
static int dissect_TeletexData_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_TeletexData(false, tvb, offset, &asn1_ctx, tree, hf_p22_TeletexData_PDU);
  return offset;
}
static int dissect_VideotexParameters_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_VideotexParameters(false, tvb, offset, &asn1_ctx, tree, hf_p22_VideotexParameters_PDU);
  return offset;
}
static int dissect_VideotexData_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_VideotexData(false, tvb, offset, &asn1_ctx, tree, hf_p22_VideotexData_PDU);
  return offset;
}
static int dissect_EncryptedParameters_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_EncryptedParameters(false, tvb, offset, &asn1_ctx, tree, hf_p22_EncryptedParameters_PDU);
  return offset;
}
static int dissect_EncryptedData_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_EncryptedData(false, tvb, offset, &asn1_ctx, tree, hf_p22_EncryptedData_PDU);
  return offset;
}
static int dissect_MessageParameters_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_MessageParameters(false, tvb, offset, &asn1_ctx, tree, hf_p22_MessageParameters_PDU);
  return offset;
}
static int dissect_MessageData_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_MessageData(false, tvb, offset, &asn1_ctx, tree, hf_p22_MessageData_PDU);
  return offset;
}
static int dissect_BilaterallyDefinedBodyPart_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_BilaterallyDefinedBodyPart(false, tvb, offset, &asn1_ctx, tree, hf_p22_BilaterallyDefinedBodyPart_PDU);
  return offset;
}
static int dissect_IPN_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_IPN(false, tvb, offset, &asn1_ctx, tree, hf_p22_IPN_PDU);
  return offset;
}
static int dissect_AbsenceAdvice_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_AbsenceAdvice(false, tvb, offset, &asn1_ctx, tree, hf_p22_AbsenceAdvice_PDU);
  return offset;
}
static int dissect_ChangeOfAddressAdvice_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_ChangeOfAddressAdvice(false, tvb, offset, &asn1_ctx, tree, hf_p22_ChangeOfAddressAdvice_PDU);
  return offset;
}
static int dissect_IPMAssemblyInstructions_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_IPMAssemblyInstructions(false, tvb, offset, &asn1_ctx, tree, hf_p22_IPMAssemblyInstructions_PDU);
  return offset;
}
static int dissect_IncompleteCopy_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_IncompleteCopy(false, tvb, offset, &asn1_ctx, tree, hf_p22_IncompleteCopy_PDU);
  return offset;
}
static int dissect_Languages_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_Languages(false, tvb, offset, &asn1_ctx, tree, hf_p22_Languages_PDU);
  return offset;
}
static int dissect_Language_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_Language(false, tvb, offset, &asn1_ctx, tree, hf_p22_Language_PDU);
  return offset;
}
static int dissect_AutoSubmitted_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_AutoSubmitted(false, tvb, offset, &asn1_ctx, tree, hf_p22_AutoSubmitted_PDU);
  return offset;
}
static int dissect_BodyPartSignatures_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_BodyPartSignatures(false, tvb, offset, &asn1_ctx, tree, hf_p22_BodyPartSignatures_PDU);
  return offset;
}
static int dissect_IPMSecurityLabel_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_IPMSecurityLabel(false, tvb, offset, &asn1_ctx, tree, hf_p22_IPMSecurityLabel_PDU);
  return offset;
}
static int dissect_BodyPartSecurityLabel_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_BodyPartSecurityLabel(false, tvb, offset, &asn1_ctx, tree, hf_p22_BodyPartSecurityLabel_PDU);
  return offset;
}
static int dissect_AuthorizationTime_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_AuthorizationTime(false, tvb, offset, &asn1_ctx, tree, hf_p22_AuthorizationTime_PDU);
  return offset;
}
static int dissect_CirculationList_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_CirculationList(false, tvb, offset, &asn1_ctx, tree, hf_p22_CirculationList_PDU);
  return offset;
}
static int dissect_CirculationMember_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_CirculationMember(false, tvb, offset, &asn1_ctx, tree, hf_p22_CirculationMember_PDU);
  return offset;
}
static int dissect_CirculationListIndicator_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_CirculationListIndicator(false, tvb, offset, &asn1_ctx, tree, hf_p22_CirculationListIndicator_PDU);
  return offset;
}
static int dissect_DistributionCodes_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_DistributionCodes(false, tvb, offset, &asn1_ctx, tree, hf_p22_DistributionCodes_PDU);
  return offset;
}
static int dissect_DistributionCode_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_DistributionCode(false, tvb, offset, &asn1_ctx, tree, hf_p22_DistributionCode_PDU);
  return offset;
}
static int dissect_ExtendedSubject_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_ExtendedSubject(false, tvb, offset, &asn1_ctx, tree, hf_p22_ExtendedSubject_PDU);
  return offset;
}
static int dissect_InformationCategories_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_InformationCategories(false, tvb, offset, &asn1_ctx, tree, hf_p22_InformationCategories_PDU);
  return offset;
}
static int dissect_InformationCategory_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_InformationCategory(false, tvb, offset, &asn1_ctx, tree, hf_p22_InformationCategory_PDU);
  return offset;
}
static int dissect_ManualHandlingInstructions_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_ManualHandlingInstructions(false, tvb, offset, &asn1_ctx, tree, hf_p22_ManualHandlingInstructions_PDU);
  return offset;
}
static int dissect_ManualHandlingInstruction_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_ManualHandlingInstruction(false, tvb, offset, &asn1_ctx, tree, hf_p22_ManualHandlingInstruction_PDU);
  return offset;
}
static int dissect_OriginatorsReference_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_OriginatorsReference(false, tvb, offset, &asn1_ctx, tree, hf_p22_OriginatorsReference_PDU);
  return offset;
}
static int dissect_PrecedencePolicyIdentifier_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_PrecedencePolicyIdentifier(false, tvb, offset, &asn1_ctx, tree, hf_p22_PrecedencePolicyIdentifier_PDU);
  return offset;
}
static int dissect_Precedence_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_Precedence(false, tvb, offset, &asn1_ctx, tree, hf_p22_Precedence_PDU);
  return offset;
}
static int dissect_GeneralTextParameters_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_GeneralTextParameters(false, tvb, offset, &asn1_ctx, tree, hf_p22_GeneralTextParameters_PDU);
  return offset;
}
static int dissect_GeneralTextData_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_GeneralTextData(false, tvb, offset, &asn1_ctx, tree, hf_p22_GeneralTextData_PDU);
  return offset;
}
static int dissect_FileTransferParameters_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_FileTransferParameters(false, tvb, offset, &asn1_ctx, tree, hf_p22_FileTransferParameters_PDU);
  return offset;
}
static int dissect_FileTransferData_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_FileTransferData(false, tvb, offset, &asn1_ctx, tree, hf_p22_FileTransferData_PDU);
  return offset;
}
static int dissect_VoiceParameters_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_VoiceParameters(false, tvb, offset, &asn1_ctx, tree, hf_p22_VoiceParameters_PDU);
  return offset;
}
static int dissect_VoiceData_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_VoiceData(false, tvb, offset, &asn1_ctx, tree, hf_p22_VoiceData_PDU);
  return offset;
}
static int dissect_ForwardedContentParameters_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_ForwardedContentParameters(false, tvb, offset, &asn1_ctx, tree, hf_p22_ForwardedContentParameters_PDU);
  return offset;
}
static int dissect_IPMEntryType_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_IPMEntryType(false, tvb, offset, &asn1_ctx, tree, hf_p22_IPMEntryType_PDU);
  return offset;
}
static int dissect_IPMSynopsis_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_IPMSynopsis(false, tvb, offset, &asn1_ctx, tree, hf_p22_IPMSynopsis_PDU);
  return offset;
}
static int dissect_BodyPartDescriptor_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_BodyPartDescriptor(false, tvb, offset, &asn1_ctx, tree, hf_p22_BodyPartDescriptor_PDU);
  return offset;
}
static int dissect_BodyPartSignatureVerification_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_BodyPartSignatureVerification(false, tvb, offset, &asn1_ctx, tree, hf_p22_BodyPartSignatureVerification_PDU);
  return offset;
}
static int dissect_IPMLocation_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_IPMLocation(false, tvb, offset, &asn1_ctx, tree, hf_p22_IPMLocation_PDU);
  return offset;
}
static int dissect_DeliveredReplyStatus_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_DeliveredReplyStatus(false, tvb, offset, &asn1_ctx, tree, hf_p22_DeliveredReplyStatus_PDU);
  return offset;
}
static int dissect_CorrelatedDeliveredReplies_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_CorrelatedDeliveredReplies(false, tvb, offset, &asn1_ctx, tree, hf_p22_CorrelatedDeliveredReplies_PDU);
  return offset;
}
static int dissect_DeliveredIPNStatus_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_DeliveredIPNStatus(false, tvb, offset, &asn1_ctx, tree, hf_p22_DeliveredIPNStatus_PDU);
  return offset;
}
static int dissect_CorrelatedDeliveredIPNs_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_CorrelatedDeliveredIPNs(false, tvb, offset, &asn1_ctx, tree, hf_p22_CorrelatedDeliveredIPNs_PDU);
  return offset;
}
static int dissect_SubmittedReplyStatus_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_SubmittedReplyStatus(false, tvb, offset, &asn1_ctx, tree, hf_p22_SubmittedReplyStatus_PDU);
  return offset;
}
static int dissect_SubmittedIPNStatus_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_SubmittedIPNStatus(false, tvb, offset, &asn1_ctx, tree, hf_p22_SubmittedIPNStatus_PDU);
  return offset;
}
static int dissect_RecipientCategory_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_RecipientCategory(false, tvb, offset, &asn1_ctx, tree, hf_p22_RecipientCategory_PDU);
  return offset;
}
static int dissect_RecipientSecurityRequest_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_RecipientSecurityRequest(false, tvb, offset, &asn1_ctx, tree, hf_p22_RecipientSecurityRequest_PDU);
  return offset;
}
static int dissect_IpnSecurityResponse_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_IpnSecurityResponse(false, tvb, offset, &asn1_ctx, tree, hf_p22_IpnSecurityResponse_PDU);
  return offset;
}
static int dissect_BodyPartTokens_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_BodyPartTokens(false, tvb, offset, &asn1_ctx, tree, hf_p22_BodyPartTokens_PDU);
  return offset;
}
static int dissect_ForwardedContentToken_PDU(tvbuff_t *tvb _U_, packet_info *pinfo _U_, proto_tree *tree _U_, void *data _U_) {
  unsigned offset = 0;
  asn1_ctx_t asn1_ctx;
  asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);
  offset = dissect_p22_ForwardedContentToken(false, tvb, offset, &asn1_ctx, tree, hf_p22_ForwardedContentToken_PDU);
  return offset;
}


/* Dissect one nested ipm level; the nesting counter and the dissection
 * depth raised by the generated code are put back if an exception passes
 * through, as a caller (TPKT) may continue with the next PDU. */
static unsigned
p22_dissect_nested_ipm(bool implicit_tag _U_, asn1_ctx_t *actx, proto_tree *tree, tvbuff_t *tvb, unsigned offset, int hf_index, unsigned nesting)
{
  volatile unsigned new_offset = offset;

  p_set_proto_depth(actx->pinfo, proto_p22, nesting + 1);
  TRY {
    new_offset = dissect_ber_sequence(implicit_tag, actx, tree, tvb, offset, IPM_sequence, hf_index, ett_p22_IPM);
  }
  CATCH_ALL {
    p_set_proto_depth(actx->pinfo, proto_p22, nesting);
    actx->pinfo->dissection_depth -= P22_IPM_DEPTH_STEP;
    RETHROW;
  }
  ENDTRY;
  p_set_proto_depth(actx->pinfo, proto_p22, nesting);
  return new_offset;
}

/*
* Dissect P22 PDUs inside a PPDU.
*/
static int
dissect_p22(tvbuff_t *tvb, packet_info *pinfo, proto_tree *parent_tree, void* data _U_)
{
	unsigned offset = 0;
	proto_item *item=NULL;
	proto_tree *tree=NULL;
	asn1_ctx_t asn1_ctx;
	asn1_ctx_init(&asn1_ctx, ASN1_ENC_BER, true, pinfo);

	if (parent_tree) {
		item = proto_tree_add_item(parent_tree, proto_p22, tvb, 0, -1, ENC_NA);
		tree = proto_item_add_subtree(item, ett_p22);
	}

	col_set_str(pinfo->cinfo, COL_PROTOCOL, "P22");
	col_set_str(pinfo->cinfo, COL_INFO, "InterPersonal");

	dissect_p22_InformationObject(true, tvb, offset, &asn1_ctx , tree, -1);
	return tvb_captured_length(tvb);
}


/*--- proto_register_p22 -------------------------------------------*/
void proto_register_p22(void) {

  /* List of fields */
  static hf_register_info hf[] =
  {
    { &hf_p22_InformationObject_PDU,
      { "InformationObject", "p22.InformationObject",
        FT_UINT32, BASE_DEC, VALS(p22_InformationObject_vals), 0,
        NULL, HFILL }},
    { &hf_p22_Heading_PDU,
      { "Heading", "p22.Heading_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_ORDescriptor_PDU,
      { "ORDescriptor", "p22.ORDescriptor_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_ThisIPMField_PDU,
      { "ThisIPMField", "p22.ThisIPMField_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_OriginatorField_PDU,
      { "OriginatorField", "p22.OriginatorField_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_AuthorizingUsersSubfield_PDU,
      { "AuthorizingUsersSubfield", "p22.AuthorizingUsersSubfield_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_PrimaryRecipientsSubfield_PDU,
      { "PrimaryRecipientsSubfield", "p22.PrimaryRecipientsSubfield_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_CopyRecipientsSubfield_PDU,
      { "CopyRecipientsSubfield", "p22.CopyRecipientsSubfield_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_BlindCopyRecipientsSubfield_PDU,
      { "BlindCopyRecipientsSubfield", "p22.BlindCopyRecipientsSubfield_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_RepliedToIPMField_PDU,
      { "RepliedToIPMField", "p22.RepliedToIPMField_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_ObsoletedIPMsSubfield_PDU,
      { "ObsoletedIPMsSubfield", "p22.ObsoletedIPMsSubfield_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_RelatedIPMsSubfield_PDU,
      { "RelatedIPMsSubfield", "p22.RelatedIPMsSubfield_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_SubjectField_PDU,
      { "SubjectField", "p22.SubjectField",
        FT_STRING, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_ExpiryTimeField_PDU,
      { "ExpiryTimeField", "p22.ExpiryTimeField",
        FT_STRING, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_ReplyTimeField_PDU,
      { "ReplyTimeField", "p22.ReplyTimeField",
        FT_STRING, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_ReplyRecipientsSubfield_PDU,
      { "ReplyRecipientsSubfield", "p22.ReplyRecipientsSubfield_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_ImportanceField_PDU,
      { "ImportanceField", "p22.ImportanceField",
        FT_UINT32, BASE_DEC, VALS(p22_ImportanceField_vals), 0,
        NULL, HFILL }},
    { &hf_p22_SensitivityField_PDU,
      { "SensitivityField", "p22.SensitivityField",
        FT_UINT32, BASE_DEC, VALS(p22_SensitivityField_vals), 0,
        NULL, HFILL }},
    { &hf_p22_AutoForwardedField_PDU,
      { "AutoForwardedField", "p22.AutoForwardedField",
        FT_BOOLEAN, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_Body_PDU,
      { "Body", "p22.Body",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_IA5TextParameters_PDU,
      { "IA5TextParameters", "p22.IA5TextParameters_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_IA5TextData_PDU,
      { "IA5TextData", "p22.IA5TextData",
        FT_STRING, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_G3FacsimileParameters_PDU,
      { "G3FacsimileParameters", "p22.G3FacsimileParameters_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_G3FacsimileData_PDU,
      { "G3FacsimileData", "p22.G3FacsimileData",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_G4Class1BodyPart_PDU,
      { "G4Class1BodyPart", "p22.G4Class1BodyPart",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_MixedModeBodyPart_PDU,
      { "MixedModeBodyPart", "p22.MixedModeBodyPart",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_TeletexParameters_PDU,
      { "TeletexParameters", "p22.TeletexParameters_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_TeletexData_PDU,
      { "TeletexData", "p22.TeletexData",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_VideotexParameters_PDU,
      { "VideotexParameters", "p22.VideotexParameters_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_VideotexData_PDU,
      { "VideotexData", "p22.VideotexData",
        FT_STRING, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_EncryptedParameters_PDU,
      { "EncryptedParameters", "p22.EncryptedParameters_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_EncryptedData_PDU,
      { "EncryptedData", "p22.EncryptedData",
        FT_BYTES, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_MessageParameters_PDU,
      { "MessageParameters", "p22.MessageParameters_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_MessageData_PDU,
      { "MessageData", "p22.MessageData_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_BilaterallyDefinedBodyPart_PDU,
      { "BilaterallyDefinedBodyPart", "p22.BilaterallyDefinedBodyPart",
        FT_BYTES, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_IPN_PDU,
      { "IPN", "p22.IPN_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_AbsenceAdvice_PDU,
      { "AbsenceAdvice", "p22.AbsenceAdvice_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_ChangeOfAddressAdvice_PDU,
      { "ChangeOfAddressAdvice", "p22.ChangeOfAddressAdvice_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_IPMAssemblyInstructions_PDU,
      { "IPMAssemblyInstructions", "p22.IPMAssemblyInstructions_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_IncompleteCopy_PDU,
      { "IncompleteCopy", "p22.IncompleteCopy_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_Languages_PDU,
      { "Languages", "p22.Languages",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_Language_PDU,
      { "Language", "p22.Language",
        FT_STRING, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_AutoSubmitted_PDU,
      { "AutoSubmitted", "p22.AutoSubmitted",
        FT_UINT32, BASE_DEC, VALS(p22_AutoSubmitted_vals), 0,
        NULL, HFILL }},
    { &hf_p22_BodyPartSignatures_PDU,
      { "BodyPartSignatures", "p22.BodyPartSignatures",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_IPMSecurityLabel_PDU,
      { "IPMSecurityLabel", "p22.IPMSecurityLabel_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_BodyPartSecurityLabel_PDU,
      { "BodyPartSecurityLabel", "p22.BodyPartSecurityLabel",
        FT_UINT32, BASE_DEC, VALS(p22_BodyPartSecurityLabel_vals), 0,
        NULL, HFILL }},
    { &hf_p22_AuthorizationTime_PDU,
      { "AuthorizationTime", "p22.AuthorizationTime",
        FT_ABSOLUTE_TIME, ABSOLUTE_TIME_LOCAL, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_CirculationList_PDU,
      { "CirculationList", "p22.CirculationList",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_CirculationMember_PDU,
      { "CirculationMember", "p22.CirculationMember_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_CirculationListIndicator_PDU,
      { "CirculationListIndicator", "p22.CirculationListIndicator_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_DistributionCodes_PDU,
      { "DistributionCodes", "p22.DistributionCodes",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_DistributionCode_PDU,
      { "DistributionCode", "p22.DistributionCode_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_ExtendedSubject_PDU,
      { "ExtendedSubject", "p22.ExtendedSubject_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_InformationCategories_PDU,
      { "InformationCategories", "p22.InformationCategories",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_InformationCategory_PDU,
      { "InformationCategory", "p22.InformationCategory_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_ManualHandlingInstructions_PDU,
      { "ManualHandlingInstructions", "p22.ManualHandlingInstructions",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_ManualHandlingInstruction_PDU,
      { "ManualHandlingInstruction", "p22.ManualHandlingInstruction_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_OriginatorsReference_PDU,
      { "OriginatorsReference", "p22.OriginatorsReference_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_PrecedencePolicyIdentifier_PDU,
      { "PrecedencePolicyIdentifier", "p22.PrecedencePolicyIdentifier",
        FT_OID, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_Precedence_PDU,
      { "Precedence", "p22.Precedence",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_GeneralTextParameters_PDU,
      { "GeneralTextParameters", "p22.GeneralTextParameters",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_GeneralTextData_PDU,
      { "GeneralTextData", "p22.GeneralTextData",
        FT_STRING, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_FileTransferParameters_PDU,
      { "FileTransferParameters", "p22.FileTransferParameters_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_FileTransferData_PDU,
      { "FileTransferData", "p22.FileTransferData",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_VoiceParameters_PDU,
      { "VoiceParameters", "p22.VoiceParameters_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_VoiceData_PDU,
      { "VoiceData", "p22.VoiceData",
        FT_BYTES, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_ForwardedContentParameters_PDU,
      { "ForwardedContentParameters", "p22.ForwardedContentParameters_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_IPMEntryType_PDU,
      { "IPMEntryType", "p22.IPMEntryType",
        FT_UINT32, BASE_DEC, VALS(p22_IPMEntryType_vals), 0,
        NULL, HFILL }},
    { &hf_p22_IPMSynopsis_PDU,
      { "IPMSynopsis", "p22.IPMSynopsis",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_BodyPartDescriptor_PDU,
      { "BodyPartDescriptor", "p22.BodyPartDescriptor_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_BodyPartSignatureVerification_PDU,
      { "BodyPartSignatureVerification", "p22.BodyPartSignatureVerification",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_IPMLocation_PDU,
      { "IPMLocation", "p22.IPMLocation",
        FT_UINT32, BASE_DEC, VALS(p22_IPMLocation_vals), 0,
        NULL, HFILL }},
    { &hf_p22_DeliveredReplyStatus_PDU,
      { "DeliveredReplyStatus", "p22.DeliveredReplyStatus",
        FT_INT32, BASE_DEC, VALS(p22_DeliveredReplyStatus_vals), 0,
        NULL, HFILL }},
    { &hf_p22_CorrelatedDeliveredReplies_PDU,
      { "CorrelatedDeliveredReplies", "p22.CorrelatedDeliveredReplies",
        FT_UINT32, BASE_DEC, VALS(p22_CorrelatedDeliveredReplies_vals), 0,
        NULL, HFILL }},
    { &hf_p22_DeliveredIPNStatus_PDU,
      { "DeliveredIPNStatus", "p22.DeliveredIPNStatus",
        FT_INT32, BASE_DEC, VALS(p22_DeliveredIPNStatus_vals), 0,
        NULL, HFILL }},
    { &hf_p22_CorrelatedDeliveredIPNs_PDU,
      { "CorrelatedDeliveredIPNs", "p22.CorrelatedDeliveredIPNs",
        FT_UINT32, BASE_DEC, VALS(p22_CorrelatedDeliveredIPNs_vals), 0,
        NULL, HFILL }},
    { &hf_p22_SubmittedReplyStatus_PDU,
      { "SubmittedReplyStatus", "p22.SubmittedReplyStatus",
        FT_INT32, BASE_DEC, VALS(p22_SubmittedReplyStatus_vals), 0,
        NULL, HFILL }},
    { &hf_p22_SubmittedIPNStatus_PDU,
      { "SubmittedIPNStatus", "p22.SubmittedIPNStatus",
        FT_INT32, BASE_DEC, VALS(p22_SubmittedIPNStatus_vals), 0,
        NULL, HFILL }},
    { &hf_p22_RecipientCategory_PDU,
      { "RecipientCategory", "p22.RecipientCategory",
        FT_INT32, BASE_DEC, VALS(p22_RecipientCategory_vals), 0,
        NULL, HFILL }},
    { &hf_p22_RecipientSecurityRequest_PDU,
      { "RecipientSecurityRequest", "p22.RecipientSecurityRequest",
        FT_BYTES, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_IpnSecurityResponse_PDU,
      { "IpnSecurityResponse", "p22.IpnSecurityResponse_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_BodyPartTokens_PDU,
      { "BodyPartTokens", "p22.BodyPartTokens",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_ForwardedContentToken_PDU,
      { "ForwardedContentToken", "p22.ForwardedContentToken",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_ipm,
      { "ipm", "p22.ipm_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_ipn,
      { "ipn", "p22.ipn_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_heading,
      { "heading", "p22.heading_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_body,
      { "body", "p22.body",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_type,
      { "type", "p22.type",
        FT_OID, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_value,
      { "value", "p22.value_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_this_IPM,
      { "this-IPM", "p22.this_IPM_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "ThisIPMField", HFILL }},
    { &hf_p22_originator,
      { "originator", "p22.originator_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "OriginatorField", HFILL }},
    { &hf_p22_authorizing_users,
      { "authorizing-users", "p22.authorizing_users",
        FT_UINT32, BASE_DEC, NULL, 0,
        "AuthorizingUsersField", HFILL }},
    { &hf_p22_primary_recipients,
      { "primary-recipients", "p22.primary_recipients",
        FT_UINT32, BASE_DEC, NULL, 0,
        "PrimaryRecipientsField", HFILL }},
    { &hf_p22_copy_recipients,
      { "copy-recipients", "p22.copy_recipients",
        FT_UINT32, BASE_DEC, NULL, 0,
        "CopyRecipientsField", HFILL }},
    { &hf_p22_blind_copy_recipients,
      { "blind-copy-recipients", "p22.blind_copy_recipients",
        FT_UINT32, BASE_DEC, NULL, 0,
        "BlindCopyRecipientsField", HFILL }},
    { &hf_p22_replied_to_IPM,
      { "replied-to-IPM", "p22.replied_to_IPM_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "RepliedToIPMField", HFILL }},
    { &hf_p22_obsoleted_IPMs,
      { "obsoleted-IPMs", "p22.obsoleted_IPMs",
        FT_UINT32, BASE_DEC, NULL, 0,
        "ObsoletedIPMsField", HFILL }},
    { &hf_p22_related_IPMs,
      { "related-IPMs", "p22.related_IPMs",
        FT_UINT32, BASE_DEC, NULL, 0,
        "RelatedIPMsField", HFILL }},
    { &hf_p22_subject,
      { "subject", "p22.subject",
        FT_STRING, BASE_NONE, NULL, 0,
        "SubjectField", HFILL }},
    { &hf_p22_expiry_time,
      { "expiry-time", "p22.expiry_time",
        FT_STRING, BASE_NONE, NULL, 0,
        "ExpiryTimeField", HFILL }},
    { &hf_p22_reply_time,
      { "reply-time", "p22.reply_time",
        FT_STRING, BASE_NONE, NULL, 0,
        "ReplyTimeField", HFILL }},
    { &hf_p22_reply_recipients,
      { "reply-recipients", "p22.reply_recipients",
        FT_UINT32, BASE_DEC, NULL, 0,
        "ReplyRecipientsField", HFILL }},
    { &hf_p22_importance,
      { "importance", "p22.importance",
        FT_UINT32, BASE_DEC, VALS(p22_ImportanceField_vals), 0,
        "ImportanceField", HFILL }},
    { &hf_p22_sensitivity,
      { "sensitivity", "p22.sensitivity",
        FT_UINT32, BASE_DEC, VALS(p22_SensitivityField_vals), 0,
        "SensitivityField", HFILL }},
    { &hf_p22_auto_forwarded,
      { "auto-forwarded", "p22.auto_forwarded",
        FT_BOOLEAN, BASE_NONE, NULL, 0,
        "AutoForwardedField", HFILL }},
    { &hf_p22_extensions,
      { "extensions", "p22.extensions",
        FT_UINT32, BASE_DEC, NULL, 0,
        "ExtensionsField", HFILL }},
    { &hf_p22_user,
      { "user", "p22.user_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "ORName", HFILL }},
    { &hf_p22_user_relative_identifier,
      { "user-relative-identifier", "p22.user_relative_identifier",
        FT_STRING, BASE_NONE, NULL, 0,
        "LocalIPMIdentifier", HFILL }},
    { &hf_p22_recipient,
      { "recipient", "p22.recipient_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "ORDescriptor", HFILL }},
    { &hf_p22_notification_requests,
      { "notification-requests", "p22.notification_requests",
        FT_BYTES, BASE_NONE, NULL, 0,
        "NotificationRequests", HFILL }},
    { &hf_p22_reply_requested,
      { "reply-requested", "p22.reply_requested",
        FT_BOOLEAN, BASE_NONE, NULL, 0,
        "BOOLEAN", HFILL }},
    { &hf_p22_recipient_extensions,
      { "recipient-extensions", "p22.recipient_extensions",
        FT_UINT32, BASE_DEC, NULL, 0,
        "RecipientExtensionsField", HFILL }},
    { &hf_p22_formal_name,
      { "formal-name", "p22.formal_name_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "ORName", HFILL }},
    { &hf_p22_free_form_name,
      { "free-form-name", "p22.free_form_name",
        FT_STRING, BASE_NONE, NULL, 0,
        "FreeFormName", HFILL }},
    { &hf_p22_telephone_number,
      { "telephone-number", "p22.telephone_number",
        FT_STRING, BASE_NONE, NULL, 0,
        "TelephoneNumber", HFILL }},
    { &hf_p22_RecipientExtensionsField_item,
      { "IPMSExtension", "p22.IPMSExtension_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_AuthorizingUsersField_item,
      { "AuthorizingUsersSubfield", "p22.AuthorizingUsersSubfield_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_PrimaryRecipientsField_item,
      { "PrimaryRecipientsSubfield", "p22.PrimaryRecipientsSubfield_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_CopyRecipientsField_item,
      { "CopyRecipientsSubfield", "p22.CopyRecipientsSubfield_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_BlindCopyRecipientsField_item,
      { "BlindCopyRecipientsSubfield", "p22.BlindCopyRecipientsSubfield_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_ObsoletedIPMsField_item,
      { "ObsoletedIPMsSubfield", "p22.ObsoletedIPMsSubfield_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_RelatedIPMsField_item,
      { "RelatedIPMsSubfield", "p22.RelatedIPMsSubfield_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_ReplyRecipientsField_item,
      { "ReplyRecipientsSubfield", "p22.ReplyRecipientsSubfield_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_ExtensionsField_item,
      { "IPMSExtension", "p22.IPMSExtension_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_Body_item,
      { "BodyPart", "p22.BodyPart",
        FT_UINT32, BASE_DEC, VALS(p22_BodyPart_vals), 0,
        NULL, HFILL }},
    { &hf_p22_basic,
      { "basic", "p22.basic",
        FT_UINT32, BASE_DEC, VALS(p22_T_basic_vals), 0,
        NULL, HFILL }},
    { &hf_p22_ia5_text,
      { "ia5-text", "p22.ia5_text_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "IA5TextBodyPart", HFILL }},
    { &hf_p22_g3_facsimile,
      { "g3-facsimile", "p22.g3_facsimile_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "G3FacsimileBodyPart", HFILL }},
    { &hf_p22_g4_class1,
      { "g4-class1", "p22.g4_class1",
        FT_UINT32, BASE_DEC, NULL, 0,
        "G4Class1BodyPart", HFILL }},
    { &hf_p22_teletex,
      { "teletex", "p22.teletex_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "TeletexBodyPart", HFILL }},
    { &hf_p22_videotex,
      { "videotex", "p22.videotex_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "VideotexBodyPart", HFILL }},
    { &hf_p22_encrypted_bp,
      { "encrypted", "p22.encrypted_bp_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "EncryptedBodyPart", HFILL }},
    { &hf_p22_message,
      { "message", "p22.message_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "MessageBodyPart", HFILL }},
    { &hf_p22_mixed_mode,
      { "mixed-mode", "p22.mixed_mode",
        FT_UINT32, BASE_DEC, NULL, 0,
        "MixedModeBodyPart", HFILL }},
    { &hf_p22_bilaterally_defined,
      { "bilaterally-defined", "p22.bilaterally_defined",
        FT_BYTES, BASE_NONE, NULL, 0,
        "BilaterallyDefinedBodyPart", HFILL }},
    { &hf_p22_nationally_defined,
      { "nationally-defined", "p22.nationally_defined_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "NationallyDefinedBodyPart", HFILL }},
    { &hf_p22_extended,
      { "extended", "p22.extended_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "ExtendedBodyPart", HFILL }},
    { &hf_p22_extended_parameters,
      { "parameters", "p22.extended_parameters_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "INSTANCE_OF", HFILL }},
    { &hf_p22_extended_data,
      { "data", "p22.extended.data_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "INSTANCE_OF", HFILL }},
    { &hf_p22_ia5text_parameters,
      { "parameters", "p22.ia5text_parameters_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "IA5TextParameters", HFILL }},
    { &hf_p22_ia5text_data,
      { "data", "p22.ia5text.data",
        FT_STRING, BASE_NONE, NULL, 0,
        "IA5TextData", HFILL }},
    { &hf_p22_repertoire,
      { "repertoire", "p22.repertoire",
        FT_UINT32, BASE_DEC, VALS(p22_Repertoire_vals), 0,
        NULL, HFILL }},
    { &hf_p22_g3facsimile_parameters,
      { "parameters", "p22.g3facsimile_parameters_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "G3FacsimileParameters", HFILL }},
    { &hf_p22_g3facsimile_data,
      { "data", "p22.g3facsimile.data",
        FT_UINT32, BASE_DEC, NULL, 0,
        "G3FacsimileData", HFILL }},
    { &hf_p22_number_of_pages,
      { "number-of-pages", "p22.number_of_pages",
        FT_INT32, BASE_DEC, NULL, 0,
        "INTEGER", HFILL }},
    { &hf_p22_g3facsimile_non_basic_parameters,
      { "non-basic-parameters", "p22.g3facsimile_non_basic_parameters",
        FT_BYTES, BASE_NONE, NULL, 0,
        "G3FacsimileNonBasicParameters", HFILL }},
    { &hf_p22_G3FacsimileData_item,
      { "G3FacsimileData item", "p22.G3FacsimileData_item",
        FT_BYTES, BASE_NONE, NULL, 0,
        "BIT_STRING", HFILL }},
    { &hf_p22_G4Class1BodyPart_item,
      { "Interchange-Data-Element", "p22.Interchange_Data_Element_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_MixedModeBodyPart_item,
      { "Interchange-Data-Element", "p22.Interchange_Data_Element_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_teletex_parameters,
      { "parameters", "p22.teletex_parameters_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "TeletexParameters", HFILL }},
    { &hf_p22_teletex_data,
      { "data", "p22.teletex.data",
        FT_UINT32, BASE_DEC, NULL, 0,
        "TeletexData", HFILL }},
    { &hf_p22_telex_compatible,
      { "telex-compatible", "p22.telex_compatible",
        FT_BOOLEAN, BASE_NONE, NULL, 0,
        "BOOLEAN", HFILL }},
    { &hf_p22_teletex_non_basic_parameters,
      { "non-basic-parameters", "p22.teletex_non_basic_parameters_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "TeletexNonBasicParameters", HFILL }},
    { &hf_p22_TeletexData_item,
      { "TeletexData item", "p22.TeletexData_item",
        FT_STRING, BASE_NONE, NULL, 0,
        "TeletexString", HFILL }},
    { &hf_p22_videotex_parameters,
      { "parameters", "p22.videotex_parameters_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "VideotexParameters", HFILL }},
    { &hf_p22_videotex_data,
      { "data", "p22.videotex.data",
        FT_STRING, BASE_NONE, NULL, 0,
        "VideotexData", HFILL }},
    { &hf_p22_syntax,
      { "syntax", "p22.syntax",
        FT_INT32, BASE_DEC, VALS(p22_VideotexSyntax_vals), 0,
        "VideotexSyntax", HFILL }},
    { &hf_p22_encrypted_parameters,
      { "parameters", "p22.encrypted_parameters_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "EncryptedParameters", HFILL }},
    { &hf_p22_encrypted_data,
      { "data", "p22.encrypted.data",
        FT_BYTES, BASE_NONE, NULL, 0,
        "EncryptedData", HFILL }},
    { &hf_p22_algorithm_identifier,
      { "algorithm-identifier", "p22.algorithm_identifier_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "AlgorithmIdentifier", HFILL }},
    { &hf_p22_originator_certificates,
      { "originator-certificates", "p22.originator_certificates",
        FT_UINT32, BASE_DEC, NULL, 0,
        "ExtendedCertificates", HFILL }},
    { &hf_p22_message_parameters,
      { "parameters", "p22.message_parameters_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "MessageParameters", HFILL }},
    { &hf_p22_message_data,
      { "data", "p22.message.data_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "MessageData", HFILL }},
    { &hf_p22_delivery_time,
      { "delivery-time", "p22.delivery_time",
        FT_STRING, BASE_NONE, NULL, 0,
        "MessageDeliveryTime", HFILL }},
    { &hf_p22_delivery_envelope,
      { "delivery-envelope", "p22.delivery_envelope_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "OtherMessageDeliveryFields", HFILL }},
    { &hf_p22_subject_ipm,
      { "subject-ipm", "p22.subject_ipm_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "SubjectIPMField", HFILL }},
    { &hf_p22_ipn_originator,
      { "ipn-originator", "p22.ipn_originator_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "IPNOriginatorField", HFILL }},
    { &hf_p22_ipm_intended_recipient,
      { "ipm-intended-recipient", "p22.ipm_intended_recipient_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "IPMIntendedRecipientField", HFILL }},
    { &hf_p22_conversion_eits,
      { "conversion-eits", "p22.conversion_eits_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "ConversionEITsField", HFILL }},
    { &hf_p22_notification_extensions,
      { "notification-extensions", "p22.notification_extensions",
        FT_UINT32, BASE_DEC, NULL, 0,
        "NotificationExtensionsField", HFILL }},
    { &hf_p22_non_receipt_reason,
      { "non-receipt-reason", "p22.non_receipt_reason",
        FT_UINT32, BASE_DEC, VALS(p22_NonReceiptReasonField_vals), 0,
        "NonReceiptReasonField", HFILL }},
    { &hf_p22_discard_reason,
      { "discard-reason", "p22.discard_reason",
        FT_UINT32, BASE_DEC, VALS(p22_DiscardReasonField_vals), 0,
        "DiscardReasonField", HFILL }},
    { &hf_p22_auto_forward_comment,
      { "auto-forward-comment", "p22.auto_forward_comment",
        FT_STRING, BASE_NONE, NULL, 0,
        "AutoForwardCommentField", HFILL }},
    { &hf_p22_returned_ipm,
      { "returned-ipm", "p22.returned_ipm_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "ReturnedIPMField", HFILL }},
    { &hf_p22_nrn_extensions,
      { "nrn-extensions", "p22.nrn_extensions",
        FT_UINT32, BASE_DEC, NULL, 0,
        "NRNExtensionsField", HFILL }},
    { &hf_p22_receipt_time,
      { "receipt-time", "p22.receipt_time",
        FT_STRING, BASE_NONE, NULL, 0,
        "ReceiptTimeField", HFILL }},
    { &hf_p22_acknowledgment_mode,
      { "acknowledgment-mode", "p22.acknowledgment_mode",
        FT_UINT32, BASE_DEC, VALS(p22_AcknowledgmentModeField_vals), 0,
        "AcknowledgmentModeField", HFILL }},
    { &hf_p22_suppl_receipt_info,
      { "suppl-receipt-info", "p22.suppl_receipt_info",
        FT_STRING, BASE_NONE, NULL, 0,
        "SupplReceiptInfoField", HFILL }},
    { &hf_p22_rn_extensions,
      { "rn-extensions", "p22.rn_extensions",
        FT_UINT32, BASE_DEC, NULL, 0,
        "RNExtensionsField", HFILL }},
    { &hf_p22_NotificationExtensionsField_item,
      { "IPMSExtension", "p22.IPMSExtension_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_NRNExtensionsField_item,
      { "IPMSExtension", "p22.IPMSExtension_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_RNExtensionsField_item,
      { "IPMSExtension", "p22.IPMSExtension_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_OtherNotificationTypeFields_item,
      { "IPMSExtension", "p22.IPMSExtension_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_advice,
      { "advice", "p22.advice",
        FT_UINT32, BASE_DEC, VALS(p22_BodyPart_vals), 0,
        "BodyPart", HFILL }},
    { &hf_p22_next_available,
      { "next-available", "p22.next_available",
        FT_STRING, BASE_NONE, NULL, 0,
        "Time", HFILL }},
    { &hf_p22_new_address,
      { "new-address", "p22.new_address_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "ORDescriptor", HFILL }},
    { &hf_p22_effective_from,
      { "effective-from", "p22.effective_from",
        FT_STRING, BASE_NONE, NULL, 0,
        "Time", HFILL }},
    { &hf_p22_assembly_instructions,
      { "assembly-instructions", "p22.assembly_instructions",
        FT_UINT32, BASE_DEC, NULL, 0,
        "BodyPartReferences", HFILL }},
    { &hf_p22_BodyPartReferences_item,
      { "BodyPartReference", "p22.BodyPartReference",
        FT_UINT32, BASE_DEC, VALS(p22_BodyPartReference_vals), 0,
        NULL, HFILL }},
    { &hf_p22_stored_entry,
      { "stored-entry", "p22.stored_entry",
        FT_UINT32, BASE_DEC, NULL, 0,
        "SequenceNumber", HFILL }},
    { &hf_p22_stored_content,
      { "stored-content", "p22.stored_content",
        FT_UINT32, BASE_DEC, NULL, 0,
        "SequenceNumber", HFILL }},
    { &hf_p22_submitted_body_part,
      { "submitted-body-part", "p22.submitted_body_part",
        FT_UINT64, BASE_DEC, NULL, 0,
        "INTEGER_1_MAX", HFILL }},
    { &hf_p22_stored_body_part,
      { "stored-body-part", "p22.stored_body_part_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_message_entry,
      { "message-entry", "p22.message_entry",
        FT_UINT32, BASE_DEC, NULL, 0,
        "SequenceNumber", HFILL }},
    { &hf_p22_body_part_number,
      { "body-part-number", "p22.body_part_number",
        FT_UINT64, BASE_DEC, NULL, 0,
        "BodyPartNumber", HFILL }},
    { &hf_p22_Languages_item,
      { "Language", "p22.Language",
        FT_STRING, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_BodyPartSignatures_item,
      { "BodyPartSignatures item", "p22.BodyPartSignatures_item_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_body_part_signature,
      { "body-part-signature", "p22.body_part_signature_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "BodyPartSignature", HFILL }},
    { &hf_p22_originator_certificate_selector,
      { "originator-certificate-selector", "p22.originator_certificate_selector_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "CertificateAssertion", HFILL }},
    { &hf_p22_algorithmIdentifier,
      { "algorithmIdentifier", "p22.algorithmIdentifier_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_encrypted,
      { "encrypted", "p22.encrypted",
        FT_BYTES, BASE_NONE, NULL, 0,
        "BIT_STRING", HFILL }},
    { &hf_p22_content_security_label,
      { "content-security-label", "p22.content_security_label_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "SecurityLabel", HFILL }},
    { &hf_p22_heading_security_label,
      { "heading-security-label", "p22.heading_security_label_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "SecurityLabel", HFILL }},
    { &hf_p22_body_part_security_labels,
      { "body-part-security-labels", "p22.body_part_security_labels",
        FT_UINT32, BASE_DEC, NULL, 0,
        "SEQUENCE_OF_BodyPartSecurityLabel", HFILL }},
    { &hf_p22_body_part_security_labels_item,
      { "BodyPartSecurityLabel", "p22.BodyPartSecurityLabel",
        FT_UINT32, BASE_DEC, VALS(p22_BodyPartSecurityLabel_vals), 0,
        NULL, HFILL }},
    { &hf_p22_body_part_unlabelled,
      { "body-part-unlabelled", "p22.body_part_unlabelled_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_body_part_security_label,
      { "body-part-security-label", "p22.body_part_security_label_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "SecurityLabel", HFILL }},
    { &hf_p22_CirculationList_item,
      { "CirculationMember", "p22.CirculationMember_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_circulation_recipient,
      { "circulation-recipient", "p22.circulation_recipient_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "RecipientSpecifier", HFILL }},
    { &hf_p22_checked,
      { "checked", "p22.checked",
        FT_UINT32, BASE_DEC, VALS(p22_Checkmark_vals), 0,
        "Checkmark", HFILL }},
    { &hf_p22_simple,
      { "simple", "p22.simple_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_timestamped,
      { "timestamped", "p22.timestamped",
        FT_ABSOLUTE_TIME, ABSOLUTE_TIME_LOCAL, NULL, 0,
        "CirculationTime", HFILL }},
    { &hf_p22_signed,
      { "signed", "p22.signed_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "CirculationSignature", HFILL }},
    { &hf_p22_circulation_signature_algorithm_identifier,
      { "algorithm-identifier", "p22.circulation_signature_algorithm_identifier_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "CirculationSignatureAlgorithmIdentifier", HFILL }},
    { &hf_p22_timestamp,
      { "timestamp", "p22.timestamp",
        FT_ABSOLUTE_TIME, ABSOLUTE_TIME_LOCAL, NULL, 0,
        "CirculationTime", HFILL }},
    { &hf_p22_circulation_signature_data,
      { "circulation-signature-data", "p22.circulation_signature_data_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "CirculationSignatureData", HFILL }},
    { &hf_p22_DistributionCodes_item,
      { "DistributionCode", "p22.DistributionCode_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_oid_code,
      { "oid-code", "p22.oid_code",
        FT_OID, BASE_NONE, NULL, 0,
        "OBJECT_IDENTIFIER", HFILL }},
    { &hf_p22_alphanumeric_code,
      { "alphanumeric-code", "p22.alphanumeric_code_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "AlphaCode", HFILL }},
    { &hf_p22_or_descriptor,
      { "or-descriptor", "p22.or_descriptor_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "ORDescriptor", HFILL }},
    { &hf_p22_InformationCategories_item,
      { "InformationCategory", "p22.InformationCategory_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_reference,
      { "reference", "p22.reference",
        FT_OID, BASE_NONE, NULL, 0,
        "OBJECT_IDENTIFIER", HFILL }},
    { &hf_p22_description,
      { "description", "p22.description_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "DescriptionString", HFILL }},
    { &hf_p22_ManualHandlingInstructions_item,
      { "ManualHandlingInstruction", "p22.ManualHandlingInstruction_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_GeneralTextParameters_item,
      { "CharacterSetRegistration", "p22.CharacterSetRegistration",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_related_stored_file,
      { "related-stored-file", "p22.related_stored_file",
        FT_UINT32, BASE_DEC, NULL, 0,
        "RelatedStoredFile", HFILL }},
    { &hf_p22_contents_type,
      { "contents-type", "p22.contents_type",
        FT_UINT32, BASE_DEC, VALS(p22_Contents_Type_Attribute_vals), 0,
        "ContentsTypeParameter", HFILL }},
    { &hf_p22_environment,
      { "environment", "p22.environment_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "EnvironmentParameter", HFILL }},
    { &hf_p22_compression,
      { "compression", "p22.compression_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "CompressionParameter", HFILL }},
    { &hf_p22_file_attributes,
      { "file-attributes", "p22.file_attributes_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "FileAttributes", HFILL }},
    { &hf_p22_FileTransferData_item,
      { "FileTransferData item", "p22.FileTransferData_item_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "EXTERNAL", HFILL }},
    { &hf_p22_RelatedStoredFile_item,
      { "RelatedStoredFile item", "p22.RelatedStoredFile_item_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_file_identifier,
      { "file-identifier", "p22.file_identifier",
        FT_UINT32, BASE_DEC, VALS(p22_FileIdentifier_vals), 0,
        "FileIdentifier", HFILL }},
    { &hf_p22_relationship,
      { "relationship", "p22.relationship",
        FT_UINT32, BASE_DEC, VALS(p22_Relationship_vals), 0,
        NULL, HFILL }},
    { &hf_p22_pathname_and_version,
      { "pathname-and-version", "p22.pathname_and_version_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "PathnameandVersion", HFILL }},
    { &hf_p22_cross_reference,
      { "cross-reference", "p22.cross_reference_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "CrossReference", HFILL }},
    { &hf_p22_pathname,
      { "pathname", "p22.pathname",
        FT_UINT32, BASE_DEC, VALS(p22_Pathname_Attribute_vals), 0,
        "Pathname_Attribute", HFILL }},
    { &hf_p22_file_version,
      { "file-version", "p22.file_version",
        FT_STRING, BASE_NONE, NULL, 0,
        "GraphicString", HFILL }},
    { &hf_p22_application_cross_reference,
      { "application-cross-reference", "p22.application_cross_reference",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OCTET_STRING", HFILL }},
    { &hf_p22_message_reference,
      { "message-reference", "p22.message_reference_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "MessageReference", HFILL }},
    { &hf_p22_body_part_reference,
      { "body-part-reference", "p22.body_part_reference",
        FT_INT32, BASE_DEC, NULL, 0,
        "INTEGER", HFILL }},
    { &hf_p22_user_relative_identifier_ref,
      { "user-relative-identifier", "p22.user_relative_identifier_ref",
        FT_STRING, BASE_NONE, NULL, 0,
        "PrintableString", HFILL }},
    { &hf_p22_explicit_relationship,
      { "explicit-relationship", "p22.explicit_relationship",
        FT_INT32, BASE_DEC, VALS(p22_ExplicitRelationship_vals), 0,
        "ExplicitRelationship", HFILL }},
    { &hf_p22_descriptive_relationship,
      { "descriptive-relationship", "p22.descriptive_relationship",
        FT_STRING, BASE_NONE, NULL, 0,
        "GraphicString", HFILL }},
    { &hf_p22_document_type,
      { "document-type", "p22.document_type_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "T_document_type", HFILL }},
    { &hf_p22_document_type_name,
      { "document-type-name", "p22.document_type_name",
        FT_OID, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_parameter,
      { "parameter", "p22.parameter_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_constraint_set_and_abstract_syntax,
      { "constraint-set-and-abstract-syntax", "p22.constraint_set_and_abstract_syntax_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "T_constraint_set_and_abstract_syntax", HFILL }},
    { &hf_p22_constraint_set_name,
      { "constraint-set-name", "p22.constraint_set_name",
        FT_OID, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_abstract_syntax_name,
      { "abstract-syntax-name", "p22.abstract_syntax_name",
        FT_OID, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_application_reference,
      { "application-reference", "p22.application_reference",
        FT_UINT32, BASE_DEC, VALS(p22_GeneralIdentifier_vals), 0,
        "GeneralIdentifier", HFILL }},
    { &hf_p22_machine,
      { "machine", "p22.machine",
        FT_UINT32, BASE_DEC, VALS(p22_GeneralIdentifier_vals), 0,
        "GeneralIdentifier", HFILL }},
    { &hf_p22_operating_system,
      { "operating-system", "p22.operating_system",
        FT_OID, BASE_NONE, NULL, 0,
        "OBJECT_IDENTIFIER", HFILL }},
    { &hf_p22_user_visible_string,
      { "user-visible-string", "p22.user_visible_string",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_user_visible_string_item,
      { "user-visible-string item", "p22.user_visible_string_item",
        FT_STRING, BASE_NONE, NULL, 0,
        "GraphicString", HFILL }},
    { &hf_p22_registered_identifier,
      { "registered-identifier", "p22.registered_identifier",
        FT_OID, BASE_NONE, NULL, 0,
        "OBJECT_IDENTIFIER", HFILL }},
    { &hf_p22_descriptive_identifier,
      { "descriptive-identifier", "p22.descriptive_identifier",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_descriptive_identifier_item,
      { "descriptive-identifier item", "p22.descriptive_identifier_item",
        FT_STRING, BASE_NONE, NULL, 0,
        "GraphicString", HFILL }},
    { &hf_p22_compression_algorithm_id,
      { "compression-algorithm-id", "p22.compression_algorithm_id",
        FT_OID, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_compression_algorithm_param,
      { "compression-algorithm-param", "p22.compression_algorithm_param_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_permitted_actions,
      { "permitted-actions", "p22.permitted_actions",
        FT_BYTES, BASE_NONE, NULL, 0,
        "Permitted_Actions_Attribute", HFILL }},
    { &hf_p22_storage_account,
      { "storage-account", "p22.storage_account",
        FT_UINT32, BASE_DEC, VALS(p22_Account_Attribute_vals), 0,
        "Account_Attribute", HFILL }},
    { &hf_p22_date_and_time_of_creation,
      { "date-and-time-of-creation", "p22.date_and_time_of_creation",
        FT_UINT32, BASE_DEC, VALS(ftam_Date_and_Time_Attribute_vals), 0,
        "Date_and_Time_Attribute", HFILL }},
    { &hf_p22_date_and_time_of_last_modification,
      { "date-and-time-of-last-modification", "p22.date_and_time_of_last_modification",
        FT_UINT32, BASE_DEC, VALS(ftam_Date_and_Time_Attribute_vals), 0,
        "Date_and_Time_Attribute", HFILL }},
    { &hf_p22_date_and_time_of_last_read_access,
      { "date-and-time-of-last-read-access", "p22.date_and_time_of_last_read_access",
        FT_UINT32, BASE_DEC, VALS(ftam_Date_and_Time_Attribute_vals), 0,
        "Date_and_Time_Attribute", HFILL }},
    { &hf_p22_date_and_time_of_last_attribute_modification,
      { "date-and-time-of-last-attribute-modification", "p22.date_and_time_of_last_attribute_modification",
        FT_UINT32, BASE_DEC, VALS(ftam_Date_and_Time_Attribute_vals), 0,
        "Date_and_Time_Attribute", HFILL }},
    { &hf_p22_identity_of_creator,
      { "identity-of-creator", "p22.identity_of_creator",
        FT_UINT32, BASE_DEC, VALS(p22_User_Identity_Attribute_vals), 0,
        "User_Identity_Attribute", HFILL }},
    { &hf_p22_identity_of_last_modifier,
      { "identity-of-last-modifier", "p22.identity_of_last_modifier",
        FT_UINT32, BASE_DEC, VALS(p22_User_Identity_Attribute_vals), 0,
        "User_Identity_Attribute", HFILL }},
    { &hf_p22_identity_of_last_reader,
      { "identity-of-last-reader", "p22.identity_of_last_reader",
        FT_UINT32, BASE_DEC, VALS(p22_User_Identity_Attribute_vals), 0,
        "User_Identity_Attribute", HFILL }},
    { &hf_p22_identity_of_last_attribute_modifier,
      { "identity-of-last-attribute-modifier", "p22.identity_of_last_attribute_modifier",
        FT_UINT32, BASE_DEC, VALS(p22_User_Identity_Attribute_vals), 0,
        "User_Identity_Attribute", HFILL }},
    { &hf_p22_object_availability,
      { "object-availability", "p22.object_availability",
        FT_UINT32, BASE_DEC, VALS(ftam_Object_Availability_Attribute_vals), 0,
        "Object_Availability_Attribute", HFILL }},
    { &hf_p22_object_size,
      { "object-size", "p22.object_size",
        FT_UINT32, BASE_DEC, VALS(ftam_Object_Size_Attribute_vals), 0,
        "Object_Size_Attribute", HFILL }},
    { &hf_p22_future_object_size,
      { "future-object-size", "p22.future_object_size",
        FT_UINT32, BASE_DEC, VALS(ftam_Object_Size_Attribute_vals), 0,
        "Object_Size_Attribute", HFILL }},
    { &hf_p22_access_control,
      { "access-control", "p22.access_control",
        FT_UINT32, BASE_DEC, VALS(p22_Access_Control_Attribute_vals), 0,
        "Access_Control_Attribute", HFILL }},
    { &hf_p22_legal_qualifications,
      { "legal-qualifications", "p22.legal_qualifications",
        FT_UINT32, BASE_DEC, VALS(ftam_Legal_Qualification_Attribute_vals), 0,
        "Legal_Qualification_Attribute", HFILL }},
    { &hf_p22_private_use,
      { "private-use", "p22.private_use",
        FT_UINT32, BASE_DEC, VALS(ftam_Private_Use_Attribute_vals), 0,
        "Private_Use_Attribute", HFILL }},
    { &hf_p22_attribute_extensions,
      { "attribute-extensions", "p22.attribute_extensions",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_incomplete_pathname,
      { "incomplete-pathname", "p22.incomplete_pathname",
        FT_UINT32, BASE_DEC, NULL, 0,
        "Pathname", HFILL }},
    { &hf_p22_complete_pathname,
      { "complete-pathname", "p22.complete_pathname",
        FT_UINT32, BASE_DEC, NULL, 0,
        "Pathname", HFILL }},
    { &hf_p22_no_value_available,
      { "no-value-available", "p22.no_value_available_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_account_actual_values,
      { "actual-values", "p22.account.actual-values",
        FT_STRING, BASE_NONE, NULL, 0,
        "Account", HFILL }},
    { &hf_p22_identity_actual_values,
      { "actual-values", "p22.identity.actual-values",
        FT_STRING, BASE_NONE, NULL, 0,
        "User_Identity", HFILL }},
    { &hf_p22_actual_values,
      { "actual-values", "p22.actual_values",
        FT_UINT32, BASE_DEC, NULL, 0,
        "SET_OF_Access_Control_Element", HFILL }},
    { &hf_p22_actual_values_item,
      { "Access-Control-Element", "p22.Access_Control_Element_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_action_list,
      { "action-list", "p22.action_list",
        FT_BYTES, BASE_NONE, NULL, 0,
        "Access_Request", HFILL }},
    { &hf_p22_concurrency_access,
      { "concurrency-access", "p22.concurrency_access_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_identity,
      { "identity", "p22.identity",
        FT_STRING, BASE_NONE, NULL, 0,
        "User_Identity", HFILL }},
    { &hf_p22_passwords,
      { "passwords", "p22.passwords_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "Access_Passwords", HFILL }},
    { &hf_p22_location,
      { "location", "p22.location_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "Application_Entity_Title", HFILL }},
    { &hf_p22_read_password,
      { "read-password", "p22.read_password",
        FT_UINT32, BASE_DEC, VALS(p22_Password_vals), 0,
        "Password", HFILL }},
    { &hf_p22_insert_password,
      { "insert-password", "p22.insert_password",
        FT_UINT32, BASE_DEC, VALS(p22_Password_vals), 0,
        "Password", HFILL }},
    { &hf_p22_replace_password,
      { "replace-password", "p22.replace_password",
        FT_UINT32, BASE_DEC, VALS(p22_Password_vals), 0,
        "Password", HFILL }},
    { &hf_p22_extend_password,
      { "extend-password", "p22.extend_password",
        FT_UINT32, BASE_DEC, VALS(p22_Password_vals), 0,
        "Password", HFILL }},
    { &hf_p22_erase_password,
      { "erase-password", "p22.erase_password",
        FT_UINT32, BASE_DEC, VALS(p22_Password_vals), 0,
        "Password", HFILL }},
    { &hf_p22_read_attribute_password,
      { "read-attribute-password", "p22.read_attribute_password",
        FT_UINT32, BASE_DEC, VALS(p22_Password_vals), 0,
        "Password", HFILL }},
    { &hf_p22_change_attribute_password,
      { "change-attribute-password", "p22.change_attribute_password",
        FT_UINT32, BASE_DEC, VALS(p22_Password_vals), 0,
        "Password", HFILL }},
    { &hf_p22_delete_password,
      { "delete-password", "p22.delete_password",
        FT_UINT32, BASE_DEC, VALS(p22_Password_vals), 0,
        "Password", HFILL }},
    { &hf_p22_pass_passwords,
      { "pass-passwords", "p22.pass_passwords",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_link_password,
      { "link-password", "p22.link_password",
        FT_UINT32, BASE_DEC, VALS(p22_Password_vals), 0,
        "Password", HFILL }},
    { &hf_p22_graphic_string,
      { "graphic-string", "p22.graphic_string",
        FT_STRING, BASE_NONE, NULL, 0,
        "GraphicString", HFILL }},
    { &hf_p22_octet_string,
      { "octet-string", "p22.octet_string",
        FT_BYTES, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_Pass_Passwords_item,
      { "Password", "p22.Password",
        FT_UINT32, BASE_DEC, VALS(p22_Password_vals), 0,
        NULL, HFILL }},
    { &hf_p22_ap_title,
      { "ap-title", "p22.ap_title",
        FT_UINT32, BASE_DEC, VALS(acse_AP_title_vals), 0,
        NULL, HFILL }},
    { &hf_p22_ae_qualifier,
      { "ae-qualifier", "p22.ae_qualifier",
        FT_UINT32, BASE_DEC, VALS(acse_ASO_qualifier_vals), 0,
        NULL, HFILL }},
    { &hf_p22_voice_message_duration,
      { "voice-message-duration", "p22.voice_message_duration",
        FT_INT32, BASE_DEC, NULL, 0,
        "INTEGER", HFILL }},
    { &hf_p22_voice_encoding_type,
      { "voice-encoding-type", "p22.voice_encoding_type",
        FT_OID, BASE_NONE, NULL, 0,
        "OBJECT_IDENTIFIER", HFILL }},
    { &hf_p22_supplementary_information,
      { "supplementary-information", "p22.supplementary_information",
        FT_STRING, BASE_NONE, NULL, 0,
        "IA5String", HFILL }},
    { &hf_p22_mts_identifier,
      { "mts-identifier", "p22.mts_identifier_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "MessageDeliveryIdentifier", HFILL }},
    { &hf_p22_submission_proof,
      { "submission-proof", "p22.submission_proof_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "SubmissionProof", HFILL }},
    { &hf_p22_proof_of_submission,
      { "proof-of-submission", "p22.proof_of_submission_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "ProofOfSubmission", HFILL }},
    { &hf_p22_originating_MTA_certificate,
      { "originating-MTA-certificate", "p22.originating_MTA_certificate_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "OriginatingMTACertificate", HFILL }},
    { &hf_p22_message_submission_envelope,
      { "message-submission-envelope", "p22.message_submission_envelope_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "MessageSubmissionEnvelope", HFILL }},
    { &hf_p22_IPMSynopsis_item,
      { "BodyPartSynopsis", "p22.BodyPartSynopsis",
        FT_UINT32, BASE_DEC, VALS(p22_BodyPartSynopsis_vals), 0,
        NULL, HFILL }},
    { &hf_p22_message_synopsis,
      { "message", "p22.message_synopsis_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "MessageBodyPartSynopsis", HFILL }},
    { &hf_p22_non_message,
      { "non-message", "p22.non_message_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "NonMessageBodyPartSynopsis", HFILL }},
    { &hf_p22_number,
      { "number", "p22.number",
        FT_UINT32, BASE_DEC, NULL, 0,
        "SequenceNumber", HFILL }},
    { &hf_p22_synopsis,
      { "synopsis", "p22.synopsis",
        FT_UINT32, BASE_DEC, NULL, 0,
        "IPMSynopsis", HFILL }},
    { &hf_p22_bp_type,
      { "type", "p22.bp_type",
        FT_OID, BASE_NONE, NULL, 0,
        "OBJECT_IDENTIFIER", HFILL }},
    { &hf_p22_bp_parameters,
      { "parameters", "p22.bp_parameters_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "INSTANCE_OF", HFILL }},
    { &hf_p22_size,
      { "size", "p22.size",
        FT_INT32, BASE_DEC, NULL, 0,
        "INTEGER", HFILL }},
    { &hf_p22_processed,
      { "processed", "p22.processed",
        FT_BOOLEAN, BASE_NONE, NULL, 0,
        "BOOLEAN", HFILL }},
    { &hf_p22_data,
      { "data", "p22.data",
        FT_OID, BASE_NONE, NULL, 0,
        "OBJECT_IDENTIFIER", HFILL }},
    { &hf_p22_parameters,
      { "parameters", "p22.parameters",
        FT_OID, BASE_NONE, NULL, 0,
        "OBJECT_IDENTIFIER", HFILL }},
    { &hf_p22_this_child_entry,
      { "this-child-entry", "p22.this_child_entry",
        FT_UINT32, BASE_DEC, NULL, 0,
        "SequenceNumber", HFILL }},
    { &hf_p22_position,
      { "position", "p22.position",
        FT_INT32, BASE_DEC, NULL, 0,
        "INTEGER", HFILL }},
    { &hf_p22_BodyPartSignatureVerification_item,
      { "BodyPartSignatureVerification item", "p22.BodyPartSignatureVerification_item_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_body_part_sequence_number,
      { "body-part-sequence-number", "p22.body_part_sequence_number",
        FT_UINT64, BASE_DEC, NULL, 0,
        "BodyPartNumber", HFILL }},
    { &hf_p22_body_part_signature_status,
      { "body-part-signature", "p22.body_part_signature_status",
        FT_INT32, BASE_DEC, VALS(p7_SignatureStatus_vals), 0,
        "SignatureStatus", HFILL }},
    { &hf_p22_stored,
      { "stored", "p22.stored",
        FT_UINT32, BASE_DEC, NULL, 0,
        "SET_OF_SequenceNumber", HFILL }},
    { &hf_p22_stored_item,
      { "SequenceNumber", "p22.SequenceNumber",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_absent,
      { "absent", "p22.absent_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_no_reply_received,
      { "no-reply-received", "p22.no_reply_received_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_received_replies,
      { "received-replies", "p22.received_replies",
        FT_UINT32, BASE_DEC, NULL, 0,
        "SEQUENCE_OF_SequenceNumber", HFILL }},
    { &hf_p22_received_replies_item,
      { "SequenceNumber", "p22.SequenceNumber",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_no_ipn_received,
      { "no-ipn-received", "p22.no_ipn_received_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_ipns_received,
      { "ipns-received", "p22.ipns_received",
        FT_UINT32, BASE_DEC, NULL, 0,
        "SEQUENCE_OF_SequenceNumber", HFILL }},
    { &hf_p22_ipns_received_item,
      { "SequenceNumber", "p22.SequenceNumber",
        FT_UINT32, BASE_DEC, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_content_or_arguments,
      { "content-or-arguments", "p22.content_or_arguments",
        FT_UINT32, BASE_DEC, VALS(p22_T_content_or_arguments_vals), 0,
        "T_content_or_arguments", HFILL }},
    { &hf_p22_original_content,
      { "original-content", "p22.original_content",
        FT_BYTES, BASE_NONE, NULL, 0,
        "OriginalContent", HFILL }},
    { &hf_p22_original_security_arguments,
      { "original-security-arguments", "p22.original_security_arguments_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_original_content_integrity_check,
      { "original-content-integrity-check", "p22.original_content_integrity_check_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "OriginalContentIntegrityCheck", HFILL }},
    { &hf_p22_original_message_origin_authentication_check,
      { "original-message-origin-authentication-check", "p22.original_message_origin_authentication_check_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "OriginalMessageOriginAuthenticationCheck", HFILL }},
    { &hf_p22_original_message_token,
      { "original-message-token", "p22.original_message_token_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "OriginalMessageToken", HFILL }},
    { &hf_p22_security_diagnostic_code,
      { "security-diagnostic-code", "p22.security_diagnostic_code",
        FT_INT32, BASE_DEC, VALS(p22_SecurityDiagnosticCode_vals), 0,
        "SecurityDiagnosticCode", HFILL }},
    { &hf_p22_BodyPartTokens_item,
      { "BodyPartTokens item", "p22.BodyPartTokens_item_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_body_part_choice,
      { "body-part-choice", "p22.body_part_choice",
        FT_UINT32, BASE_DEC, VALS(p22_T_body_part_choice_vals), 0,
        "T_body_part_choice", HFILL }},
    { &hf_p22_encryption_token,
      { "encryption-token", "p22.encryption_token_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "EncryptionToken", HFILL }},
    { &hf_p22_message_or_content_body_part,
      { "message-or-content-body-part", "p22.message_or_content_body_part",
        FT_UINT32, BASE_DEC, NULL, 0,
        "BodyPartTokens", HFILL }},
    { &hf_p22_encryption_algorithm_identifier,
      { "encryption-algorithm-identifier", "p22.encryption_algorithm_identifier_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "AlgorithmIdentifier", HFILL }},
    { &hf_p22_encrypted_key,
      { "encrypted-key", "p22.encrypted_key",
        FT_BYTES, BASE_NONE, NULL, 0,
        "BIT_STRING", HFILL }},
    { &hf_p22_recipient_certificate_selector,
      { "recipient-certificate-selector", "p22.recipient_certificate_selector_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "CertificateAssertion", HFILL }},
    { &hf_p22_recipient_certificate,
      { "recipient-certificate", "p22.recipient_certificate_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "Certificates", HFILL }},
    { &hf_p22_ForwardedContentToken_item,
      { "ForwardedContentToken item", "p22.ForwardedContentToken_item_element",
        FT_NONE, BASE_NONE, NULL, 0,
        NULL, HFILL }},
    { &hf_p22_body_part_token_choice,
      { "body-part-choice", "p22.body_part_token_choice",
        FT_UINT32, BASE_DEC, VALS(p22_T_body_part_token_choice_vals), 0,
        "T_body_part_token_choice", HFILL }},
    { &hf_p22_forwarding_token,
      { "forwarding-token", "p22.forwarding_token_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "MessageToken", HFILL }},
    { &hf_p22_forwarded_content_token,
      { "message-or-content-body-part", "p22.forwarded_content_token",
        FT_UINT32, BASE_DEC, NULL, 0,
        "ForwardedContentToken", HFILL }},
    { &hf_p22_choice,
      { "choice", "p22.choice",
        FT_UINT32, BASE_DEC, VALS(p22_T_choice_vals), 0,
        NULL, HFILL }},
    { &hf_p22_non_receipt_fields,
      { "non-receipt-fields", "p22.non_receipt_fields_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "NonReceiptFields", HFILL }},
    { &hf_p22_receipt_fields,
      { "receipt-fields", "p22.receipt_fields_element",
        FT_NONE, BASE_NONE, NULL, 0,
        "ReceiptFields", HFILL }},
    { &hf_p22_other_notification_type_fields,
      { "other-notification-type-fields", "p22.other_notification_type_fields",
        FT_UINT32, BASE_DEC, NULL, 0,
        "OtherNotificationTypeFields", HFILL }},
    { &hf_p22_NotificationRequests_rn,
      { "rn", "p22.NotificationRequests.rn",
        FT_BOOLEAN, 8, NULL, 0x80,
        NULL, HFILL }},
    { &hf_p22_NotificationRequests_nrn,
      { "nrn", "p22.NotificationRequests.nrn",
        FT_BOOLEAN, 8, NULL, 0x40,
        NULL, HFILL }},
    { &hf_p22_NotificationRequests_ipm_return,
      { "ipm-return", "p22.NotificationRequests.ipm.return",
        FT_BOOLEAN, 8, NULL, 0x20,
        NULL, HFILL }},
    { &hf_p22_NotificationRequests_an_supported,
      { "an-supported", "p22.NotificationRequests.an.supported",
        FT_BOOLEAN, 8, NULL, 0x10,
        NULL, HFILL }},
    { &hf_p22_NotificationRequests_suppress_an,
      { "suppress-an", "p22.NotificationRequests.suppress.an",
        FT_BOOLEAN, 8, NULL, 0x08,
        NULL, HFILL }},
    { &hf_p22_Access_Request_read,
      { "read", "p22.Access.Request.read",
        FT_BOOLEAN, 8, NULL, 0x80,
        NULL, HFILL }},
    { &hf_p22_Access_Request_insert,
      { "insert", "p22.Access.Request.insert",
        FT_BOOLEAN, 8, NULL, 0x40,
        NULL, HFILL }},
    { &hf_p22_Access_Request_replace,
      { "replace", "p22.Access.Request.replace",
        FT_BOOLEAN, 8, NULL, 0x20,
        NULL, HFILL }},
    { &hf_p22_Access_Request_extend,
      { "extend", "p22.Access.Request.extend",
        FT_BOOLEAN, 8, NULL, 0x10,
        NULL, HFILL }},
    { &hf_p22_Access_Request_erase,
      { "erase", "p22.Access.Request.erase",
        FT_BOOLEAN, 8, NULL, 0x08,
        NULL, HFILL }},
    { &hf_p22_Access_Request_read_attribute,
      { "read-attribute", "p22.Access.Request.read.attribute",
        FT_BOOLEAN, 8, NULL, 0x04,
        NULL, HFILL }},
    { &hf_p22_Access_Request_change_attribute,
      { "change-attribute", "p22.Access.Request.change.attribute",
        FT_BOOLEAN, 8, NULL, 0x02,
        NULL, HFILL }},
    { &hf_p22_Access_Request_delete_object,
      { "delete-object", "p22.Access.Request.delete.object",
        FT_BOOLEAN, 8, NULL, 0x01,
        NULL, HFILL }},
    { &hf_p22_RecipientSecurityRequest_content_non_repudiation,
      { "content-non-repudiation", "p22.RecipientSecurityRequest.content.non.repudiation",
        FT_BOOLEAN, 8, NULL, 0x80,
        NULL, HFILL }},
    { &hf_p22_RecipientSecurityRequest_content_proof,
      { "content-proof", "p22.RecipientSecurityRequest.content.proof",
        FT_BOOLEAN, 8, NULL, 0x40,
        NULL, HFILL }},
    { &hf_p22_RecipientSecurityRequest_ipn_non_repudiation,
      { "ipn-non-repudiation", "p22.RecipientSecurityRequest.ipn.non.repudiation",
        FT_BOOLEAN, 8, NULL, 0x20,
        NULL, HFILL }},
    { &hf_p22_RecipientSecurityRequest_ipn_proof,
      { "ipn-proof", "p22.RecipientSecurityRequest.ipn.proof",
        FT_BOOLEAN, 8, NULL, 0x10,
        NULL, HFILL }},
  };

  /* List of subtrees */
  static int *ett[] = {
    &ett_p22,
    &ett_p22_InformationObject,
    &ett_p22_IPM,
    &ett_p22_IPMSExtension,
    &ett_p22_Heading,
    &ett_p22_IPMIdentifier_U,
    &ett_p22_RecipientSpecifier,
    &ett_p22_ORDescriptor,
    &ett_p22_NotificationRequests,
    &ett_p22_RecipientExtensionsField,
    &ett_p22_AuthorizingUsersField,
    &ett_p22_PrimaryRecipientsField,
    &ett_p22_CopyRecipientsField,
    &ett_p22_BlindCopyRecipientsField,
    &ett_p22_ObsoletedIPMsField,
    &ett_p22_RelatedIPMsField,
    &ett_p22_ReplyRecipientsField,
    &ett_p22_ExtensionsField,
    &ett_p22_Body,
    &ett_p22_BodyPart,
    &ett_p22_T_basic,
    &ett_p22_ExtendedBodyPart,
    &ett_p22_IA5TextBodyPart,
    &ett_p22_IA5TextParameters,
    &ett_p22_G3FacsimileBodyPart,
    &ett_p22_G3FacsimileParameters,
    &ett_p22_G3FacsimileData,
    &ett_p22_G4Class1BodyPart,
    &ett_p22_MixedModeBodyPart,
    &ett_p22_TeletexBodyPart,
    &ett_p22_TeletexParameters,
    &ett_p22_TeletexData,
    &ett_p22_VideotexBodyPart,
    &ett_p22_VideotexParameters,
    &ett_p22_EncryptedBodyPart,
    &ett_p22_EncryptedParameters,
    &ett_p22_MessageBodyPart,
    &ett_p22_MessageParameters,
    &ett_p22_IPN,
    &ett_p22_CommonFields,
    &ett_p22_NonReceiptFields,
    &ett_p22_ReceiptFields,
    &ett_p22_NotificationExtensionsField,
    &ett_p22_NRNExtensionsField,
    &ett_p22_RNExtensionsField,
    &ett_p22_OtherNotificationTypeFields,
    &ett_p22_AbsenceAdvice,
    &ett_p22_ChangeOfAddressAdvice,
    &ett_p22_IPMAssemblyInstructions,
    &ett_p22_BodyPartReferences,
    &ett_p22_BodyPartReference,
    &ett_p22_T_stored_body_part,
    &ett_p22_Languages,
    &ett_p22_BodyPartSignatures,
    &ett_p22_BodyPartSignatures_item,
    &ett_p22_Signature,
    &ett_p22_IPMSecurityLabel,
    &ett_p22_SEQUENCE_OF_BodyPartSecurityLabel,
    &ett_p22_BodyPartSecurityLabel,
    &ett_p22_CirculationList,
    &ett_p22_CirculationMember,
    &ett_p22_Checkmark,
    &ett_p22_CirculationSignatureData,
    &ett_p22_CirculationSignature,
    &ett_p22_DistributionCodes,
    &ett_p22_DistributionCode,
    &ett_p22_InformationCategories,
    &ett_p22_InformationCategory,
    &ett_p22_ManualHandlingInstructions,
    &ett_p22_GeneralTextParameters,
    &ett_p22_FileTransferParameters,
    &ett_p22_FileTransferData,
    &ett_p22_RelatedStoredFile,
    &ett_p22_RelatedStoredFile_item,
    &ett_p22_FileIdentifier,
    &ett_p22_PathnameandVersion,
    &ett_p22_CrossReference,
    &ett_p22_MessageReference,
    &ett_p22_Relationship,
    &ett_p22_Contents_Type_Attribute,
    &ett_p22_T_document_type,
    &ett_p22_T_constraint_set_and_abstract_syntax,
    &ett_p22_EnvironmentParameter,
    &ett_p22_T_user_visible_string,
    &ett_p22_GeneralIdentifier,
    &ett_p22_T_descriptive_identifier,
    &ett_p22_CompressionParameter,
    &ett_p22_FileAttributes,
    &ett_p22_Pathname_Attribute,
    &ett_p22_Account_Attribute,
    &ett_p22_User_Identity_Attribute,
    &ett_p22_Access_Control_Attribute,
    &ett_p22_SET_OF_Access_Control_Element,
    &ett_p22_Access_Control_Element,
    &ett_p22_Access_Request,
    &ett_p22_Access_Passwords,
    &ett_p22_Password,
    &ett_p22_Pass_Passwords,
    &ett_p22_Application_Entity_Title,
    &ett_p22_VoiceParameters,
    &ett_p22_ForwardedContentParameters,
    &ett_p22_SubmissionProof,
    &ett_p22_IPMSynopsis,
    &ett_p22_BodyPartSynopsis,
    &ett_p22_MessageBodyPartSynopsis,
    &ett_p22_NonMessageBodyPartSynopsis,
    &ett_p22_BodyPartDescriptor,
    &ett_p22_BodyPartSignatureVerification,
    &ett_p22_BodyPartSignatureVerification_item,
    &ett_p22_IPMLocation,
    &ett_p22_SET_OF_SequenceNumber,
    &ett_p22_CorrelatedDeliveredReplies,
    &ett_p22_SEQUENCE_OF_SequenceNumber,
    &ett_p22_CorrelatedDeliveredIPNs,
    &ett_p22_RecipientSecurityRequest,
    &ett_p22_IpnSecurityResponse,
    &ett_p22_T_content_or_arguments,
    &ett_p22_T_original_security_arguments,
    &ett_p22_BodyPartTokens,
    &ett_p22_BodyPartTokens_item,
    &ett_p22_T_body_part_choice,
    &ett_p22_EncryptionToken,
    &ett_p22_ForwardedContentToken,
    &ett_p22_ForwardedContentToken_item,
    &ett_p22_T_body_part_token_choice,
    &ett_p22_T_choice,
  };

  /* Register protocol */
  expert_module_t *expert_p22;
  static ei_register_info ei[] = {
    { &ei_p22_ipm_too_deep, { "p22.ipm_too_deep", PI_PROTOCOL, PI_WARN, "IPM nested too deeply, not dissected", EXPFILL }},
  };

  proto_p22 = proto_register_protocol("X.420 Information Object", "P22", "p22");
  expert_p22 = expert_register_protocol(proto_p22);
  expert_register_field_array(expert_p22, ei, array_length(ei));
  register_dissector("p22", dissect_p22, proto_p22);
  /* Register fields and subtrees */
  proto_register_field_array(proto_p22, hf, array_length(hf));
  proto_register_subtree_array(ett, array_length(ett));

}


/*--- proto_reg_handoff_p22 --- */
void proto_reg_handoff_p22(void) {

  register_ber_oid_dissector("2.6.1.19.0", dissect_AbsenceAdvice_PDU, proto_p22, "id-on-absence-advice");
  register_ber_oid_dissector("2.6.1.19.1", dissect_ChangeOfAddressAdvice_PDU, proto_p22, "id-on-change-of-address-advice");
  register_ber_oid_dissector("2.6.1.17.2", dissect_IPMAssemblyInstructions_PDU, proto_p22, "id-mst-assembly-instructions");
  register_ber_oid_dissector("2.6.1.5.0", dissect_IncompleteCopy_PDU, proto_p22, "id-hex-incomplete-copy");
  register_ber_oid_dissector("2.6.1.5.1", dissect_Languages_PDU, proto_p22, "id-hex-languages");
  register_ber_oid_dissector("2.6.1.5.2", dissect_AutoSubmitted_PDU, proto_p22, "id-hex-auto-submitted");
  register_ber_oid_dissector("2.6.1.5.3", dissect_BodyPartSignatures_PDU, proto_p22, "id-hex-body-part-signatures");
  register_ber_oid_dissector("2.6.1.5.4", dissect_IPMSecurityLabel_PDU, proto_p22, "id-hex-ipm-security-label");
  register_ber_oid_dissector("2.6.1.5.5", dissect_AuthorizationTime_PDU, proto_p22, "id-hex-authorization-time");
  register_ber_oid_dissector("2.6.1.5.6", dissect_CirculationList_PDU, proto_p22, "id-hex-circulation-list-recipients");
  register_ber_oid_dissector("2.6.1.20.0", dissect_CirculationListIndicator_PDU, proto_p22, "id-rex-circulation-list-indicator");
  register_ber_oid_dissector("2.6.1.5.7", dissect_DistributionCodes_PDU, proto_p22, "id-hex-distribution-codes");
  register_ber_oid_dissector("2.6.1.5.8", dissect_ExtendedSubject_PDU, proto_p22, "id-hex-extended-subject");
  register_ber_oid_dissector("2.6.1.5.9", dissect_InformationCategories_PDU, proto_p22, "id-hex-information-categories");
  register_ber_oid_dissector("2.6.1.5.10", dissect_ManualHandlingInstructions_PDU, proto_p22, "id-hex-manual-handling-instructions");
  register_ber_oid_dissector("2.6.1.5.11", dissect_OriginatorsReference_PDU, proto_p22, "id-hex-originators-reference");
  register_ber_oid_dissector("2.6.1.5.12", dissect_PrecedencePolicyIdentifier_PDU, proto_p22, "id-hex-precedence-policy-id");
  register_ber_oid_dissector("2.6.1.20.1", dissect_Precedence_PDU, proto_p22, "id-rex-precedence");
  register_ber_oid_dissector("2.6.1.4.0", dissect_IA5TextData_PDU, proto_p22, "id-et-ia5-text");
  register_ber_oid_dissector("2.6.1.11.0", dissect_IA5TextParameters_PDU, proto_p22, "id-ep-ia5-text");
  register_ber_oid_dissector("2.6.1.4.2", dissect_G3FacsimileData_PDU, proto_p22, "id-et-g3-facsimile");
  register_ber_oid_dissector("2.6.1.11.2", dissect_G3FacsimileParameters_PDU, proto_p22, "id-ep-g3-facsimile");
  register_ber_oid_dissector("2.6.1.4.3", dissect_G4Class1BodyPart_PDU, proto_p22, "id-et-g4-class1");
  register_ber_oid_dissector("2.6.1.4.4", dissect_TeletexData_PDU, proto_p22, "id-et-teletex");
  register_ber_oid_dissector("2.6.1.11.4", dissect_TeletexParameters_PDU, proto_p22, "id-ep-teletex");
  register_ber_oid_dissector("2.6.1.4.5", dissect_VideotexData_PDU, proto_p22, "id-et-videotex");
  register_ber_oid_dissector("2.6.1.11.5", dissect_VideotexParameters_PDU, proto_p22, "id-ep-videotex");
  register_ber_oid_dissector("2.6.1.4.6", dissect_EncryptedData_PDU, proto_p22, "id-et-encrypted");
  register_ber_oid_dissector("2.6.1.11.6", dissect_EncryptedParameters_PDU, proto_p22, "id-ep-encrypted");
  register_ber_oid_dissector("2.6.1.4.7", dissect_MessageData_PDU, proto_p22, "id-et-message");
  register_ber_oid_dissector("2.6.1.11.7", dissect_MessageParameters_PDU, proto_p22, "id-ep-message");
  register_ber_oid_dissector("2.6.1.4.8", dissect_MixedModeBodyPart_PDU, proto_p22, "id-et-mixed-mode");
  register_ber_oid_dissector("2.6.1.4.9", dissect_BilaterallyDefinedBodyPart_PDU, proto_p22, "id-et-bilaterally-defined");
  register_ber_oid_dissector("2.6.1.11.11", dissect_GeneralTextParameters_PDU, proto_p22, "id-ep-general-text");
  register_ber_oid_dissector("2.6.1.4.11", dissect_GeneralTextData_PDU, proto_p22, "id-et-general-text");
  register_ber_oid_dissector("2.6.1.11.12", dissect_FileTransferParameters_PDU, proto_p22, "id-ep-file-transfer");
  register_ber_oid_dissector("2.6.1.4.12", dissect_FileTransferData_PDU, proto_p22, "id-et-file-transfer");
  register_ber_oid_dissector("2.6.1.11.15", dissect_MessageParameters_PDU, proto_p22, "id-ep-notification");
  register_ber_oid_dissector("2.6.1.4.15", dissect_IPN_PDU, proto_p22, "id-et-notification");
  register_ber_oid_dissector("2.6.1.11.16", dissect_VoiceParameters_PDU, proto_p22, "id-ep-voice");
  register_ber_oid_dissector("2.6.1.4.16", dissect_VoiceData_PDU, proto_p22, "id-et-voice");
  register_ber_oid_dissector("2.6.1.11.17.2.6.1.10.1", dissect_ForwardedContentParameters_PDU, proto_p22, "id-ep-content-p22");
  register_ber_oid_dissector("2.6.1.4.17.2.6.1.10.1", dissect_InformationObject_PDU, proto_p22, "id-et-content-p22");
  register_ber_oid_dissector("2.6.1.11.17.2.6.1.10.0", dissect_ForwardedContentParameters_PDU, proto_p22, "id-ep-content-p2");
  register_ber_oid_dissector("2.6.1.4.17.2.6.1.10.0", dissect_InformationObject_PDU, proto_p22, "id-et-content-p2");
  register_ber_oid_dissector("2.6.1.11.17.1.3.26.0.4406.0.4.1", dissect_ForwardedContentParameters_PDU, proto_p22, "id-ep-content-p772");
  register_ber_oid_dissector("2.6.1.6.0", dissect_IPMEntryType_PDU, proto_p22, "id-sat-ipm-entry-type");
  register_ber_oid_dissector("2.6.1.6.1", dissect_IPMSynopsis_PDU, proto_p22, "id-sat-ipm-synopsis");
  register_ber_oid_dissector("2.6.1.6.2", dissect_BodyPartDescriptor_PDU, proto_p22, "id-sat-body-parts-summary");
  register_ber_oid_dissector("2.6.1.7.0", dissect_Heading_PDU, proto_p22, "id-hat-heading");
  register_ber_oid_dissector("2.6.1.7.1", dissect_ThisIPMField_PDU, proto_p22, "id-hat-this-ipm");
  register_ber_oid_dissector("2.6.1.7.2", dissect_OriginatorField_PDU, proto_p22, "id-hat-originator");
  register_ber_oid_dissector("2.6.1.7.3", dissect_RepliedToIPMField_PDU, proto_p22, "id-hat-replied-to-IPM");
  register_ber_oid_dissector("2.6.1.7.4", dissect_SubjectField_PDU, proto_p22, "id-hat-subject");
  register_ber_oid_dissector("2.6.1.7.5", dissect_ExpiryTimeField_PDU, proto_p22, "id-hat-expiry-time");
  register_ber_oid_dissector("2.6.1.7.6", dissect_ReplyTimeField_PDU, proto_p22, "id-hat-reply-time");
  register_ber_oid_dissector("2.6.1.7.7", dissect_ImportanceField_PDU, proto_p22, "id-hat-importance");
  register_ber_oid_dissector("2.6.1.7.8", dissect_SensitivityField_PDU, proto_p22, "id-hat-sensitivity");
  register_ber_oid_dissector("2.6.1.7.9", dissect_AutoForwardedField_PDU, proto_p22, "id-hat-auto-forwarded");
  register_ber_oid_dissector("2.6.1.7.10", dissect_AuthorizingUsersSubfield_PDU, proto_p22, "id-hat-authorizing-users");
  register_ber_oid_dissector("2.6.1.7.11", dissect_PrimaryRecipientsSubfield_PDU, proto_p22, "id-hat-primary-recipients");
  register_ber_oid_dissector("2.6.1.7.12", dissect_CopyRecipientsSubfield_PDU, proto_p22, "id-hat-copy-recipients");
  register_ber_oid_dissector("2.6.1.7.13", dissect_BlindCopyRecipientsSubfield_PDU, proto_p22, "id-hat-blind-copy-recipients");
  register_ber_oid_dissector("2.6.1.7.14", dissect_ObsoletedIPMsSubfield_PDU, proto_p22, "id-hat-obsoleted-IPMs");
  register_ber_oid_dissector("2.6.1.7.15", dissect_RelatedIPMsSubfield_PDU, proto_p22, "id-hat-related-IPMs");
  register_ber_oid_dissector("2.6.1.7.16", dissect_ReplyRecipientsSubfield_PDU, proto_p22, "id-hat-reply-recipients");
  register_ber_oid_dissector("2.6.1.7.17", dissect_IncompleteCopy_PDU, proto_p22, "id-hat-incomplete-copy");
  register_ber_oid_dissector("2.6.1.7.18", dissect_Language_PDU, proto_p22, "id-hat-languages");
  register_ber_oid_dissector("2.6.1.7.19", dissect_ORDescriptor_PDU, proto_p22, "id-hat-rn-requestors");
  register_ber_oid_dissector("2.6.1.7.20", dissect_ORDescriptor_PDU, proto_p22, "id-hat-nrn-requestors");
  register_ber_oid_dissector("2.6.1.7.21", dissect_ORDescriptor_PDU, proto_p22, "id-hat-reply-requestors");
  register_ber_oid_dissector("2.6.1.7.22", dissect_AutoSubmitted_PDU, proto_p22, "id-hat-auto-submitted");
  register_ber_oid_dissector("2.6.1.7.23", dissect_BodyPartSignatures_PDU, proto_p22, "id-hat-body-part-signatures");
  register_ber_oid_dissector("2.6.1.7.24", dissect_IPMSecurityLabel_PDU, proto_p22, "id-hat-ipm-security-label");
  register_ber_oid_dissector("2.6.1.7.25", dissect_BodyPartSecurityLabel_PDU, proto_p22, "id-hat-body-part-security-label");
  register_ber_oid_dissector("2.6.1.7.26", dissect_BodyPartTokens_PDU, proto_p22, "id-hat-body-part-encryption-token");
  register_ber_oid_dissector("2.6.1.7.27", dissect_AuthorizationTime_PDU, proto_p22, "id-hat-authorization-time");
  register_ber_oid_dissector("2.6.1.7.28", dissect_CirculationMember_PDU, proto_p22, "id-hat-circulation-list-recipients");
  register_ber_oid_dissector("2.6.1.7.29", dissect_DistributionCode_PDU, proto_p22, "id-hat-distribution-codes");
  register_ber_oid_dissector("2.6.1.7.30", dissect_ExtendedSubject_PDU, proto_p22, "id-hat-extended-subject");
  register_ber_oid_dissector("2.6.1.7.31", dissect_InformationCategory_PDU, proto_p22, "id-hat-information-category");
  register_ber_oid_dissector("2.6.1.7.32", dissect_ManualHandlingInstruction_PDU, proto_p22, "id-hat-manual-handling-instructions");
  register_ber_oid_dissector("2.6.1.7.33", dissect_OriginatorsReference_PDU, proto_p22, "id-hat-originators-reference");
  register_ber_oid_dissector("2.6.1.7.34", dissect_PrecedencePolicyIdentifier_PDU, proto_p22, "id-hat-precedence-policy-id");
  register_ber_oid_dissector("2.6.1.7.35", dissect_ForwardedContentToken_PDU, proto_p22, "id-hat-forwarded-content-token");
  register_ber_oid_dissector("2.6.1.7.37", dissect_Precedence_PDU, proto_p22, "id-hat-precedence");
  register_ber_oid_dissector("2.6.1.7.38", dissect_BodyPartSignatureVerification_PDU, proto_p22, "id-hat-body-part-signature-verification-status");
  register_ber_oid_dissector("2.6.1.8.0", dissect_Body_PDU, proto_p22, "id-bat-body");
  register_ber_oid_dissector("2.6.1.13.0", dissect_CorrelatedDeliveredIPNs_PDU, proto_p22, "id-cat-correlated-delivered-ipns");
  register_ber_oid_dissector("2.6.1.13.1", dissect_CorrelatedDeliveredReplies_PDU, proto_p22, "id-cat-correlated-delivered-replies");
  register_ber_oid_dissector("2.6.1.13.2", dissect_DeliveredIPNStatus_PDU, proto_p22, "id-cat-delivered-ipn-summary");
  register_ber_oid_dissector("2.6.1.13.3", dissect_DeliveredReplyStatus_PDU, proto_p22, "id-cat-delivered-replies-summary");
  register_ber_oid_dissector("2.6.1.13.7", dissect_IPMLocation_PDU, proto_p22, "id-cat-obsoleted-ipms");
  register_ber_oid_dissector("2.6.1.13.14", dissect_SubmittedIPNStatus_PDU, proto_p22, "id-cat-submitted-ipn-status");
  register_ber_oid_dissector("2.6.1.13.16", dissect_SubmittedReplyStatus_PDU, proto_p22, "id-cat-submitted-reply-status");
  register_ber_oid_dissector("2.6.1.13.18", dissect_RecipientCategory_PDU, proto_p22, "id-cat-recipient-category");
  register_ber_oid_dissector("2.6.1.18.0", dissect_RecipientSecurityRequest_PDU, proto_p22, "id-sec-ipm-security-request");
  register_ber_oid_dissector("2.6.1.18.1", dissect_IpnSecurityResponse_PDU, proto_p22, "id-sec-security-common-fields");


  register_ber_oid_dissector("2.6.1.10.0", dissect_p22, proto_p22, "InterPersonal Message (1984)");
  register_ber_oid_dissector("2.6.1.10.1", dissect_p22, proto_p22, "InterPersonal Message (1988)");


}
